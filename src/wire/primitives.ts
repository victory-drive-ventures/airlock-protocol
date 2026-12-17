// SPDX-License-Identifier: Apache-2.0
// airlock-protocol/wire -- AIRLOCK-WIRE-v2 primitive contracts (Apache-2.0).
//
// Wire shapes for the three primitives and the selective-disclosure receipt
// (see ../../AIRLOCK-WIRE-v2.md). The mechanisms (signing, DPoP, Merkle,
// Jetway admission) come from @airlock/tarmac; this module fixes how they
// travel over HTTP headers and MCP `_meta`, and adds the selective-
// disclosure receipt. It performs no I/O (Semgrep `airlock-wire-no-network`).

import {
  admitJetway,
  base64UrlEncode,
  canonicalStringify,
  evaluateReef,
  jwkThumbprint,
  merkleLeafHash,
  merkleProof,
  merkleRootFromHashes,
  publicOnlyJwk,
  sha256Hex,
  signText,
  stampReef,
  validateJetwayFrame,
  verifyMerkleProof,
  verifyText,
  type AdmissionResult,
  type AdmitOptions,
  type JetwayRequestFrame,
  type MerkleInclusionProof,
  type ReefEvaluation,
  type ReefOrigin,
  type ReefStamp,
  type SigningIdentity,
  type VisaClaims,
} from '@airlock/tarmac'

export const WIRE_V2 = 'AIRLOCK-WIRE-v2'

// ---------------------------------------------------------------------------
// §2 Reef: ReefTaintEnvelope
// ---------------------------------------------------------------------------

/** A payload with its Reef stamp and the stamps of everything it was derived from. */
export interface ReefTaintEnvelope<T = unknown> {
  v: 2
  typ: 'airlock.reef'
  payload: T
  /** The stamp over canonical(payload). */
  stamp: ReefStamp
  /** Parent stamps (and theirs), oldest first. */
  ancestors: ReefStamp[]
}

export interface SealOptions {
  origin: ReefOrigin
  source: string
  /** Envelopes this payload was derived from: their lineage is carried forward. */
  derivedFrom?: ReefTaintEnvelope[]
  ts?: string
}

export async function sealReefEnvelope<T>(payload: T, options: SealOptions, stamper: SigningIdentity): Promise<ReefTaintEnvelope<T>> {
  const parents = options.derivedFrom ?? []
  const ancestors = dedupeStamps(parents.flatMap((p) => [...p.ancestors, p.stamp]))
  const stamp = await stampReef(canonicalStringify(payload), { origin: options.origin, source: options.source, parents: parents.map((p) => p.stamp), ts: options.ts }, stamper)
  return { v: 2, typ: 'airlock.reef', payload, stamp, ancestors }
}

function dedupeStamps(stamps: ReefStamp[]): ReefStamp[] {
  const seen = new Set<string>()
  return stamps.filter((s) => (seen.has(s.lineageHash) ? false : (seen.add(s.lineageHash), true)))
}

export type ReefOpen<T> = { ok: true; payload: T; evaluation: ReefEvaluation } | { ok: false; reason: string; evaluation: ReefEvaluation | null }

/** Verifies the stamp binds this exact payload, then evaluates the whole lineage (fail-closed). */
export async function openReefEnvelope<T>(raw: unknown, trustedKids: ReadonlySet<string>): Promise<ReefOpen<T>> {
  const env = raw as ReefTaintEnvelope<T> | null
  if (!env || env.v !== 2 || env.typ !== 'airlock.reef' || !env.stamp || !Array.isArray(env.ancestors)) return { ok: false, reason: 'not an airlock.reef v2 envelope', evaluation: null }
  const evaluation = await evaluateReef([...env.ancestors, env.stamp], { trustedKids })
  if ((await sha256Hex(canonicalStringify(env.payload))) !== env.stamp.contentSha256) return { ok: false, reason: 'payload does not match its Reef stamp', evaluation }
  return { ok: true, payload: env.payload, evaluation }
}

/** §1.3 HTTP binding: the stamp travels as one header; ancestors by lineage hash only. */
export function reefHeaders(env: ReefTaintEnvelope): Record<string, string> {
  return {
    'Airlock-Reef-Origin': env.stamp.origin,
    'Airlock-Reef-Lineage': env.stamp.lineageHash,
    'Airlock-Reef-Parents': env.stamp.parents.join(','),
  }
}

// ---------------------------------------------------------------------------
// §3 Visa + DPoP: VisaCapabilityToken, DpopProofHeader
// ---------------------------------------------------------------------------

/** A Visa as it travels: the compact JWS plus its decoded claims (for display only; never trusted unverified). */
export interface VisaCapabilityToken {
  token: string
  claims: VisaClaims
}

/** The JOSE header of a DPoP proof (RFC 9449 §4.2). */
export interface DpopProofHeader {
  typ: 'dpop+jwt'
  alg: 'ES256'
  jwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string }
}

/** RFC 9449 §7.1: `Authorization: DPoP <visa>` + `DPoP: <proof>`. */
export function visaRequestHeaders(visa: string, proof: string): Record<string, string> {
  return { Authorization: `DPoP ${visa}`, DPoP: proof }
}

/** Reads the two headers back. Rejects Bearer: a Visa is never a bearer token. */
export function readVisaRequestHeaders(headers: Record<string, string | undefined>): { visa: string; dpop: string } | null {
  const get = (name: string) => Object.entries(headers).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1]
  const auth = get('authorization')
  const dpop = get('dpop')
  const m = auth ? /^DPoP ([A-Za-z0-9_.-]+)$/.exec(auth) : null
  if (!m || !dpop || !/^[A-Za-z0-9_.-]+$/.test(dpop)) return null
  return { visa: m[1]!, dpop }
}

/** Decodes a Visa's claims for display. Does NOT verify: use presentVisa / admitJetwayTunnel. */
export function decodeVisaForDisplay(token: string): VisaCapabilityToken | null {
  try {
    const part = token.split('.')[1]
    if (!part) return null
    const json = atob(part.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (part.length % 4)) % 4))
    return { token, claims: JSON.parse(json) as VisaClaims }
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------
// §4 Jetway: JetwayToolTunnel over MCP tools/call
// ---------------------------------------------------------------------------

/** One governed tool call as it crosses the wire. */
export interface JetwayToolTunnel {
  v: 2
  frame: JetwayRequestFrame
  visa: string
  dpop: string
  /** Reef stamps for the arguments (own stamp + ancestors). */
  reef: ReefStamp[]
}

export function buildJetwayTunnel(frame: JetwayRequestFrame, visa: string, dpop: string, reef: ReefTaintEnvelope): JetwayToolTunnel {
  return { v: 2, frame, visa, dpop, reef: [...reef.ancestors, reef.stamp] }
}

/** §4.1 MCP binding: a JSON-RPC tools/call whose `_meta.airlock.jetway` carries the tunnel. */
export function toMcpToolsCall(t: JetwayToolTunnel, rpcId: string | number) {
  return {
    jsonrpc: '2.0' as const,
    id: rpcId,
    method: 'tools/call' as const,
    params: {
      name: t.frame.tool,
      arguments: t.frame.args,
      _meta: { airlock: { jetway: { v: 2, id: t.frame.id, action: t.frame.action, visa: t.visa, dpop: t.dpop, reef: t.reef } } },
    },
  }
}

/** Rebuilds the tunnel from a tools/call. Returns null if the shape is wrong; schema validation happens at admission. */
export function fromMcpToolsCall(rpc: unknown): JetwayToolTunnel | null {
  const r = rpc as { method?: unknown; params?: { name?: unknown; arguments?: unknown; _meta?: { airlock?: { jetway?: Record<string, unknown> } } } } | null
  const j = r?.params?._meta?.airlock?.jetway
  if (r?.method !== 'tools/call' || !j || j.v !== 2) return null
  if (typeof j.visa !== 'string' || typeof j.dpop !== 'string' || !Array.isArray(j.reef)) return null
  const frame = { v: 1, kind: 'jetway.request', id: j.id, tool: r.params?.name, action: j.action, args: r.params?.arguments ?? {} }
  if (!validateJetwayFrame(frame).ok) return null
  return { v: 2, frame: frame as JetwayRequestFrame, visa: j.visa, dpop: j.dpop, reef: j.reef as ReefStamp[] }
}

/** Admission for a tunnel: frame schema + Visa/DPoP binding + Reef evaluation, via @airlock/tarmac. */
export function admitJetwayTunnel(t: JetwayToolTunnel, options: AdmitOptions): Promise<AdmissionResult> {
  return admitJetway({ frame: t.frame, visa: t.visa, dpop: t.dpop, reef: t.reef }, options)
}

// ---------------------------------------------------------------------------
// §5 Selective-Disclosure receipts
// ---------------------------------------------------------------------------

export type ClaimClass = 'decision' | 'metadata' | 'pii' | 'phi' | 'mna'
export const SENSITIVE_CLAIM_CLASSES: readonly ClaimClass[] = ['pii', 'phi', 'mna']

/** What the issuer signs. Claim names are NOT listed: the count and root reveal nothing about them. */
export interface SelectiveDisclosureHeader {
  v: 1
  typ: 'airlock.sd-receipt'
  /** Optional binding to a v1 CompactReceipt (`rid`). */
  rid: string | null
  claims: number
  root: string
  iat: string
  kid: string
}

export interface SelectiveDisclosureReceipt {
  header: SelectiveDisclosureHeader
  sig: string
  publicKeyJwk: JsonWebKey
}

/** Held by the issuer/subject only: the salts and raw values. Never sent whole. */
export interface SdClaimSecret {
  name: string
  class: ClaimClass
  salt: string
  value: unknown
}

export interface SdIssued {
  receipt: SelectiveDisclosureReceipt
  secrets: SdClaimSecret[]
}

/** A revealed claim, or (for sensitive ones) an inclusion-only commitment. */
export type SdDisclosure =
  | { mode: 'revealed'; name: string; class: ClaimClass; salt: string; value: unknown; proof: MerkleInclusionProof }
  /** `class` on a commitment is the presenter's label only: the verifier cannot open the leaf to check it. */
  | { mode: 'committed'; class: ClaimClass; leafHash: string; proof: MerkleInclusionProof }

export interface SdPresentation {
  receipt: SelectiveDisclosureReceipt
  audience: 'auditor' | 'regulator' | 'counterparty' | 'public'
  disclosures: SdDisclosure[]
}

const leafOf = (c: SdClaimSecret) => canonicalStringify({ name: c.name, class: c.class, salt: c.salt, value: c.value })

/** Issues a receipt over named, classed claims. Each leaf is salted (128 bits) so a sensitive value cannot be brute-forced from its leaf hash. */
export async function issueSelectiveDisclosureReceipt(
  claims: Record<string, { class: ClaimClass; value: unknown }>,
  issuer: SigningIdentity,
  options: { rid?: string | null; iat?: string } = {},
): Promise<SdIssued> {
  const secrets: SdClaimSecret[] = Object.keys(claims)
    .sort()
    .map((name) => ({ name, class: claims[name]!.class, salt: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))), value: claims[name]!.value }))
  if (secrets.length === 0) throw new Error('sd-receipt: at least one claim is required')
  const leafHashes = await Promise.all(secrets.map((s) => merkleLeafHash(leafOf(s))))
  const header: SelectiveDisclosureHeader = {
    v: 1,
    typ: 'airlock.sd-receipt',
    rid: options.rid ?? null,
    claims: secrets.length,
    root: await merkleRootFromHashes(leafHashes),
    iat: options.iat ?? new Date().toISOString(),
    kid: issuer.kid,
  }
  return { receipt: { header, sig: await signText(issuer, canonicalStringify(header)), publicKeyJwk: issuer.publicKeyJwk }, secrets }
}

/**
 * Builds a presentation. Claims named in `reveal` are revealed only if their
 * class is non-sensitive; every other claim the caller lists in `commit`
 * travels as an inclusion-only commitment (leaf hash + proof, no salt, no
 * value). Refuses to reveal a sensitive claim, whatever the caller asks.
 */
export async function presentSelectiveDisclosure(
  issued: SdIssued,
  audience: SdPresentation['audience'],
  reveal: readonly string[],
  commit: readonly string[] = [],
): Promise<SdPresentation> {
  const leafHashes = await Promise.all(issued.secrets.map((s) => merkleLeafHash(leafOf(s))))
  const index = new Map(issued.secrets.map((s, i) => [s.name, i]))
  const disclosures: SdDisclosure[] = []
  for (const name of reveal) {
    const i = index.get(name)
    if (i === undefined) throw new Error(`sd-receipt: no claim named ${name}`)
    const s = issued.secrets[i]!
    if (SENSITIVE_CLAIM_CLASSES.includes(s.class)) throw new Error(`sd-receipt: ${s.class} claims are never revealed (${name})`)
    disclosures.push({ mode: 'revealed', name: s.name, class: s.class, salt: s.salt, value: s.value, proof: await merkleProof(leafHashes, i) })
  }
  for (const name of commit) {
    const i = index.get(name)
    if (i === undefined) throw new Error(`sd-receipt: no claim named ${name}`)
    disclosures.push({ mode: 'committed', class: issued.secrets[i]!.class, leafHash: leafHashes[i]!, proof: await merkleProof(leafHashes, i) })
  }
  return { receipt: issued.receipt, audience, disclosures }
}

export interface SdVerification {
  ok: boolean
  /** Revealed claims, by name. */
  claims: Record<string, unknown>
  /** Count of claims proven present without being revealed. */
  committed: number
  failures: string[]
}

/** Stateless verifier: signature + kid binding + every Merkle proof. Rejects a presentation that reveals a sensitive class. */
export async function verifySelectiveDisclosure(raw: unknown, trustedKids?: ReadonlySet<string>): Promise<SdVerification> {
  const failures: string[] = []
  const claims: Record<string, unknown> = {}
  let committed = 0
  try {
    const p = raw as SdPresentation
    const h = p?.receipt?.header
    if (!h || h.v !== 1 || h.typ !== 'airlock.sd-receipt' || !Array.isArray(p.disclosures)) return { ok: false, claims, committed, failures: ['not an airlock.sd-receipt presentation'] }
    if ('d' in (p.receipt.publicKeyJwk ?? {})) failures.push('issuer key carries private key material')
    if ((await jwkThumbprint(p.receipt.publicKeyJwk)) !== h.kid) failures.push('kid does not match the issuer key')
    if (trustedKids && !trustedKids.has(h.kid)) failures.push('issuer key is not pinned')
    if (!(await verifyText(publicOnlyJwk(p.receipt.publicKeyJwk), canonicalStringify(h), p.receipt.sig))) failures.push('receipt signature does not verify')
    for (const [k, d] of p.disclosures.entries()) {
      if (d.proof?.size !== h.claims) {
        failures.push(`disclosure ${k}: proof size does not match the receipt`)
        continue
      }
      if (d.mode === 'revealed') {
        if (SENSITIVE_CLAIM_CLASSES.includes(d.class)) {
          failures.push(`disclosure ${k}: reveals a ${d.class} claim`)
          continue
        }
        const leaf = await merkleLeafHash(canonicalStringify({ name: d.name, class: d.class, salt: d.salt, value: d.value }))
        if (!(await verifyMerkleProof(leaf, d.proof, h.root))) failures.push(`disclosure ${k} (${d.name}): not in the receipt`)
        else if (d.name in claims) failures.push(`disclosure ${k}: duplicate claim ${d.name}`)
        else claims[d.name] = d.value
      } else if (d.mode === 'committed') {
        if (!(await verifyMerkleProof(d.leafHash, d.proof, h.root))) failures.push(`disclosure ${k}: commitment not in the receipt`)
        else committed++
      } else failures.push(`disclosure ${k}: unknown mode`)
    }
  } catch (error) {
    failures.push(`malformed presentation: ${String(error)}`)
  }
  return { ok: failures.length === 0, claims, committed, failures }
}
