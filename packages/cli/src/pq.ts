// SPDX-License-Identifier: Apache-2.0
// The post-quantum half of a seal: a Horizon ML-DSA-65 signature (FIPS 204) from the runtime's own WebCrypto, which has it
// from Node 24 on. Older Node versions make ES256-only seals, and say so when they cannot check a signature.
// AIRLOCK_PQ=ML-DSA-87 asks for the strongest set, with SHA-384. Then nothing weaker is written or accepted as enough.
import { checkHorizonText, createMlDsaIdentity, signHorizonText, type HorizonTextSignature } from '@airlock/tarmac/internal/cove'
import { GateError } from './io'

const DOMAIN = 'airlock-seal/v1'

/** Node prints a warning on first use of ML-DSA, which would land in the agent's hook output. Only that one is dropped. */
const emit = process.emitWarning.bind(process) as (...args: unknown[]) => void
process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
  const text = typeof warning === 'string' ? warning : warning.message
  if (/^The ML-DSA-(?:65|87) Web Crypto API algorithm is an experimental feature/.test(text)) return
  emit(warning, ...rest)
}) as typeof process.emitWarning

/** True when this computer is set to ML-DSA-87. A misspelt value must not quietly mean the weaker default. */
export function strongPq(): boolean {
  const v = process.env.AIRLOCK_PQ?.trim()
  if (v && v !== 'ML-DSA-65' && v !== 'ML-DSA-87') throw new GateError('usage', 'AIRLOCK_PQ must be ML-DSA-65 or ML-DSA-87')
  return v === 'ML-DSA-87'
}

/** Undefined where this Node has no ML-DSA, unless ML-DSA-87 is required. The private key ends with this process, like the ES256 one. */
export async function signSeal(text: string, strong: boolean): Promise<HorizonTextSignature | undefined> {
  try {
    return await signHorizonText(await createMlDsaIdentity(strong ? 'ML-DSA-87' : 'ML-DSA-65'), DOMAIN, text)
  } catch {
    if (strong) throw new Error('AIRLOCK_PQ asks for ML-DSA-87, which this Node version does not have. Nothing was sealed; the receipts are kept. Use Node 24 or later')
    // Also when an experimental API changes: the ES256 signature still seals, and `receipt verify` reports what is missing.
    return undefined
  }
}

export const checkSeal = (pq: unknown, text: string): Promise<'ok' | 'bad' | 'unsupported'> => checkHorizonText(pq, DOMAIN, text)
