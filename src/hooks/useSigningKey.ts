// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react'
import { exportPublicKeyJwk, generateSigningKeyPair, jwkThumbprint } from '../lib/crypto'

export type SigningKeyState =
  | { phase: 'loading' }
  | { phase: 'ready'; keyPair: CryptoKeyPair; publicJwk: JsonWebKey; thumbprint: string }
  | { phase: 'error'; message: string }

export function useSigningKey(): SigningKeyState {
  const [state, setState] = useState<SigningKeyState>({ phase: 'loading' })

  useEffect(() => {
    let cancelled = false

    async function setup() {
      const keyPair = await generateSigningKeyPair()
      const publicJwk = await exportPublicKeyJwk(keyPair.publicKey)
      const thumbprint = await jwkThumbprint(publicJwk)
      return { keyPair, publicJwk, thumbprint }
    }

    setup()
      .then((result) => {
        if (!cancelled) setState({ phase: 'ready', ...result })
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setState({
            phase: 'error',
            message: error instanceof Error ? error.message : String(error),
          })
        }
      })

    return () => {
      cancelled = true
    }
  }, [])

  return state
}
