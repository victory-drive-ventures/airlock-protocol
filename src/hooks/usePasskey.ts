// SPDX-License-Identifier: Apache-2.0
import { useCallback, useState } from 'react'
import { bytesToBase64 } from '../lib/crypto'
import { isWebAuthnSupported, registerPasskey, type PasskeyRegistration } from '../lib/webauthn'

export type PasskeyState =
  | { phase: 'unsupported' }
  | { phase: 'unregistered' }
  | { phase: 'registering' }
  | { phase: 'ready'; credentialId: ArrayBuffer; credentialIdB64: string; publicKeySpki: ArrayBuffer }
  | { phase: 'error'; message: string }

export function usePasskey() {
  const [state, setState] = useState<PasskeyState>(() =>
    isWebAuthnSupported() ? { phase: 'unregistered' } : { phase: 'unsupported' },
  )

  const ensureRegistered = useCallback(async (): Promise<Extract<PasskeyState, { phase: 'ready' }>> => {
    if (state.phase === 'ready') return state

    setState({ phase: 'registering' })
    try {
      const reg: PasskeyRegistration = await registerPasskey()
      const ready = {
        phase: 'ready' as const,
        credentialId: reg.credentialId,
        credentialIdB64: bytesToBase64(new Uint8Array(reg.credentialId)),
        publicKeySpki: reg.publicKeySpki,
      }
      setState(ready)
      return ready
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error)
      setState({ phase: 'error', message })
      throw error
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state])

  return { state, ensureRegistered }
}
