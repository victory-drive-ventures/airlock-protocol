// SPDX-License-Identifier: Apache-2.0
import { bytesToHex, canonicalStringify, sha256Hex, signCanonicalJson, verifyCanonicalJson } from './crypto'
import type { DecisionStatus } from './airlock'
import type { ProxyToolMap } from './mcpImport'

/**
 * AirLock Server Certificate: a signed statement binding one MCP server to
 * (a) the exact policy binary that governs it, (b) the exact tool map the
 * proxy will enforce, and (c) the decision posture each tool evaluated to.
 *
 * It is self-signed by this session's ES256 key (the same key that signs
 * every receipt) -- there is no certificate authority here. What it proves:
 * "this policy.wasm, with this tool map, produced these decisions, and the
 * holder of key <kid> attested to that at <issued_at>". Change one byte of
 * the policy, the map, or the posture and the signature stops verifying.
 */
export interface AirLockCertificate {
  type: 'AirLockServerCertificate'
  version: 1
  serial: string
  subject: { server: string; transport: 'stdio' | 'remote' | 'unknown'; command: string | null }
  context: string
  posture: {
    allow: number
    step_up: number
    deny: number
    guardrail_score: number
    tools: { tool: string; action: string; decision: DecisionStatus }[]
  }
  policy: { artifact: 'policy.wasm'; sha256: string }
  tool_map_sha256: string
  issued_at: string
  not_after: string
  issuer: { kid: string; alg: 'ES256'; self_signed: true }
}

export interface SignedCertificate {
  certificate: AirLockCertificate
  canonical: string
  signature_b64: string
}

let policyHashPromise: Promise<string> | null = null

/** SHA-256 of the policy.wasm bytes this page actually loaded (fetched once, cached). */
export function policyWasmSha256(url = `${import.meta.env.BASE_URL}policy.wasm`): Promise<string> {
  if (!policyHashPromise) {
    policyHashPromise = fetch(url)
      .then((r) => {
        if (!r.ok) throw new Error(`policy.wasm fetch failed (${r.status})`)
        return r.arrayBuffer()
      })
      .then((buf) => crypto.subtle.digest('SHA-256', buf))
      .then((d) => bytesToHex(new Uint8Array(d)))
      .catch((err: unknown) => {
        policyHashPromise = null
        throw err
      })
  }
  return policyHashPromise
}

export async function issueCertificate(args: {
  server: string
  transport: AirLockCertificate['subject']['transport']
  command: string | null
  context: string
  toolMap: ProxyToolMap
  decisions: { tool: string; action: string; decision: DecisionStatus }[]
  guardrailScore: number
  privateKey: CryptoKey
  kid: string
  validDays?: number
}): Promise<SignedCertificate> {
  const policySha = await policyWasmSha256()
  const mapSha = await sha256Hex(canonicalStringify(args.toolMap))
  const issued = new Date()
  const notAfter = new Date(issued.getTime() + (args.validDays ?? 90) * 86_400_000)
  const count = (s: DecisionStatus) => args.decisions.filter((d) => d.decision === s).length

  const body: Omit<AirLockCertificate, 'serial'> = {
    type: 'AirLockServerCertificate',
    version: 1,
    subject: { server: args.server, transport: args.transport, command: args.command },
    context: args.context,
    posture: {
      allow: count('ALLOW'),
      step_up: count('CHALLENGE_REQUIRED'),
      deny: count('DENY'),
      guardrail_score: args.guardrailScore,
      tools: [...args.decisions].sort((a, b) => (a.tool < b.tool ? -1 : a.tool > b.tool ? 1 : 0)),
    },
    policy: { artifact: 'policy.wasm', sha256: policySha },
    tool_map_sha256: mapSha,
    issued_at: issued.toISOString(),
    not_after: notAfter.toISOString(),
    issuer: { kid: args.kid, alg: 'ES256', self_signed: true },
  }
  // Serial = first 16 bytes of the hash of everything else: unique per issuance, reproducible by a verifier.
  const serial = (await sha256Hex(canonicalStringify(body))).slice(0, 32)
  const certificate: AirLockCertificate = { ...body, serial }
  const canonical = canonicalStringify(certificate)
  const signature_b64 = await signCanonicalJson(args.privateKey, canonical)
  return { certificate, canonical, signature_b64 }
}

export function verifyCertificate(publicKey: CryptoKey, signed: SignedCertificate): Promise<boolean> {
  return verifyCanonicalJson(publicKey, canonicalStringify(signed.certificate), signed.signature_b64)
}

export function guardrailLabel(score: number): { label: string; tone: string } {
  if (score >= 100) return { label: 'Airtight', tone: 'text-emerald-300' }
  if (score >= 80) return { label: 'Sealed', tone: 'text-teal-300' }
  if (score >= 50) return { label: 'Pressurized', tone: 'text-amber-300' }
  return { label: 'Leaky', tone: 'text-red-300' }
}

/**
 * Share of risky tools (by classifier rule) that are NOT auto-allowed, with
 * high-risk tools weighted double. A configuration-derived score: it measures
 * how much of the dangerous surface sits behind a step-up or a deny, not how
 * secure the downstream server itself is.
 */
export function guardrailScore(rows: { risk: 'high' | 'medium' | 'low'; decision: DecisionStatus | null }[]): number {
  let total = 0
  let guarded = 0
  for (const r of rows) {
    if (r.risk === 'low' || !r.decision) continue
    const w = r.risk === 'high' ? 2 : 1
    total += w
    if (r.decision !== 'ALLOW') guarded += w
  }
  return total === 0 ? 100 : Math.round((guarded / total) * 100)
}
