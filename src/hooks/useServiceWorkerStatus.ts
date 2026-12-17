// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react'

export type ServiceWorkerStatus = 'disabled-in-dev' | 'unsupported' | 'registering' | 'ready' | 'error'

export function useServiceWorkerStatus(): ServiceWorkerStatus {
  const [status, setStatus] = useState<ServiceWorkerStatus>(() => {
    if (!import.meta.env.PROD) return 'disabled-in-dev'
    if (!('serviceWorker' in navigator)) return 'unsupported'
    return 'registering'
  })

  useEffect(() => {
    if (status !== 'registering') return
    let cancelled = false
    navigator.serviceWorker.ready
      .then(() => {
        if (!cancelled) setStatus('ready')
      })
      .catch(() => {
        if (!cancelled) setStatus('error')
      })
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return status
}
