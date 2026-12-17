// SPDX-License-Identifier: Apache-2.0
// airlock-protocol/wire -- AIRLOCK-WIRE-v2.2 execution-receipt attestations (Apache-2.0).
//
// See ../../AIRLOCK-WIRE-v2.md §8. A v1 receipt (§2.4) stays exactly as it
// was; v2.2 adds an optional, detachable attestation of the same receipt:
//
//   in-toto Statement v1
//     subject   [{ name: "airlock-receipt:<rid>", digest: { sha256: rid } }]
//               (+ the SD-receipt root, when one is bound)
//     predicate airlock.execution-receipt/v1: decision summary, signed taint
//               lineage, key_id, revocation_epoch, alg, and optional
//               X.509 / WebAuthn / TPM bindings
//   wrapped in a DSSE envelope (Tarmac's signDsse), exportable as PEP 740.
//
// The alg is pinned per key by the verifier (no cipher-suite agility):
// "ES256" today, "ES256+ML-DSA-65" as the post-quantum upgrade hook.
// Mechanisms come from @airlock/tarmac; this module fixes the shapes. No I/O.

import {
  canonicalStringify,
  intotoStatement,
  sha256Hex,
  signStatement,
  toPep740,
  verifyStatement,
  type DsseAlg,
  type DsseEnvelope,
  type DsseTrustedKey,
  type InTotoStatement,
  type Pep740Attestation,
  type PqSigner,
  type PqVerifier,
  type SigningIdentity,
} from '@airlock/tarmac'
import type { CompactReceipt } from '../../spec/airlock-pep'
import type { SelectiveDisclosureReceipt } from './primitives'

export const WIRE_V2_2 = 'AIRLOCK-WIRE-v2.2'
export const EXECUTION_RECEIPT_PREDICATE = 'https://airlock.dev/attestation/execution-receipt/v1'

/** Hardware evidence that the signing key, or the local inference host, is what it claims. */
export interface HardwareAttestationQuote {
  scheme: 'webauthn' | 'tpm2'
  /** SHA-256 hex the quote signs over: SHA-256(rid ‖ ":" ‖ nonce). */
  binding: string
  nonce: string
  /** base64 quote / attestation object; verified by the PEP, opaque here. */
  quote: string
}

export interface ExecutionReceiptPredicate {
  wire: typeof WIRE_V2_2
  rid: string
  action: string
  dec: CompactReceipt['dec']
  br: CompactReceipt['br']
  tl: string[]
  ts: string
  key_id: string
  alg: DsseAlg
  revocation_epoch: number
  /** Inference ran on 127.0.0.1 over tainted context: the quote makes it "defensible evidence". */
  local_inference: { host: '127.0.0.1'; tainted: boolean } | null
  sd_root: string | null
  bindings: {
    x509_chain: string[] | null
    webauthn_credential_id: string | null
    hardware_quote: HardwareAttestationQuote | null
  }
}

export interface AttestOptions {
  alg?: DsseAlg
  revocationEpoch?: number
  pq?: PqSigner
  sd?: SelectiveDisclosureReceipt
  localInference?: { tainted: boolean }
  x509Chain?: string[]
  webauthnCredentialId?: string
  hardwareQuote?: HardwareAttestationQuote
}

export async function hardwareQuoteBinding(rid: string, nonce: string): Promise<string> {
  return sha256Hex(`${rid}:${nonce}`)
}

/** Attests a v1 CompactReceipt as a DSSE-wrapped in-toto statement. The v1 receipt is unchanged. */
export async function attestReceipt(compact: CompactReceipt, signer: SigningIdentity, options: AttestOptions = {}): Promise<DsseEnvelope> {
  if (!/^[0-9a-f]{64}$/.test(compact.rid)) throw new Error('attest: rid must be SHA-256 hex')
  if (options.hardwareQuote && options.hardwareQuote.binding !== (await hardwareQuoteBinding(compact.rid, options.hardwareQuote.nonce))) {
    throw new Error('attest: hardware quote is not bound to this receipt')
  }
  if (options.sd && options.sd.header.rid !== null && options.sd.header.rid !== compact.rid) throw new Error('attest: SD receipt is bound to another rid')
  const alg = options.alg ?? 'ES256'
  const epoch = options.revocationEpoch ?? 0
  const predicate: ExecutionReceiptPredicate = {
    wire: WIRE_V2_2,
    rid: compact.rid,
    action: compact.act,
    dec: compact.dec,
    br: compact.br,
    tl: [...compact.tl],
    ts: compact.ts,
    key_id: signer.kid,
    alg,
    revocation_epoch: epoch,
    local_inference: options.localInference ? { host: '127.0.0.1', tainted: options.localInference.tainted } : null,
    sd_root: options.sd?.header.root ?? null,
    bindings: {
      x509_chain: options.x509Chain ?? null,
      webauthn_credential_id: options.webauthnCredentialId ?? null,
      hardware_quote: options.hardwareQuote ?? null,
    },
  }
  const subject = [{ name: `airlock-receipt:${compact.rid}`, digest: { sha256: compact.rid } }]
  if (options.sd) subject.push({ name: 'airlock-sd-root', digest: { sha256: await sha256Hex(canonicalStringify(options.sd.header)) } })
  return signStatement(intotoStatement(subject, EXECUTION_RECEIPT_PREDICATE, predicate), signer, {
    alg,
    revocationEpoch: epoch,
    ...(options.pq ? { pq: options.pq } : {}),
  })
}

export type ReceiptAttestationCheck =
  | { ok: true; predicate: ExecutionReceiptPredicate; statement: InTotoStatement<ExecutionReceiptPredicate> }
  | { ok: false; reason: string }

/**
 * Verifies the envelope against pinned keys and checks that it attests
 * exactly this CompactReceipt (rid, decision, blast radius, lineage, time).
 * Pass the v1 receipt through verifyCompactReceipt as before; this is additive.
 */
export async function verifyReceiptAttestation(
  envelope: DsseEnvelope,
  compact: CompactReceipt,
  trusted: ReadonlyMap<string, DsseTrustedKey>,
  options: { pq?: PqVerifier; requireHardwareQuote?: boolean } = {},
): Promise<ReceiptAttestationCheck> {
  const v = await verifyStatement<ExecutionReceiptPredicate>(envelope, trusted, { predicateType: EXECUTION_RECEIPT_PREDICATE, ...(options.pq ? { pq: options.pq } : {}) })
  if (!v.ok) return v
  const p = v.statement.predicate
  const subjectOk = v.statement.subject.some((s) => s.digest.sha256 === compact.rid)
  const same =
    subjectOk &&
    p?.wire === WIRE_V2_2 &&
    p.rid === compact.rid &&
    p.action === compact.act &&
    p.dec === compact.dec &&
    p.br === compact.br &&
    p.ts === compact.ts &&
    canonicalStringify(p.tl) === canonicalStringify(compact.tl) &&
    p.key_id === v.keyid &&
    p.alg === envelope.signatures.find((s) => s.keyid === v.keyid)?.alg
  if (!same) return { ok: false, reason: 'attestation does not match the receipt' }
  const q = p.bindings?.hardware_quote ?? null
  if (q && q.binding !== (await hardwareQuoteBinding(compact.rid, q.nonce))) return { ok: false, reason: 'hardware quote is bound to another receipt' }
  if (options.requireHardwareQuote && !q) return { ok: false, reason: 'hardware quote required' }
  return { ok: true, predicate: p, statement: v.statement }
}

/** PEP 740 export of a receipt attestation (single signature). */
export function receiptAsPep740(envelope: DsseEnvelope, options: { certificate?: string | null; webauthnCredentialId?: string } = {}): Pep740Attestation {
  return toPep740(envelope, {
    certificate: options.certificate ?? null,
    ...(options.webauthnCredentialId ? { webauthn_credential_id: options.webauthnCredentialId } : {}),
    transparency_entries: [],
  })
}
