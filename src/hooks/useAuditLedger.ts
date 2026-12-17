// SPDX-License-Identifier: Apache-2.0
import { useCallback, useEffect, useState } from 'react'
import type { ContestabilityReceipt } from '../lib/airlock'
import { appendToLedger, exportLedgerNdjson, getLedgerHead, isOpfsSupported } from '../lib/ledger'

export interface AuditLedgerApi {
  supported: boolean
  head: string | null
  seq: number
  append: (receipt: ContestabilityReceipt) => Promise<{ head: string; seq: number } | null>
  exportNdjson: () => Promise<void>
}

export function useAuditLedger(): AuditLedgerApi {
  const supported = isOpfsSupported()
  const [head, setHead] = useState<string | null>(null)
  const [seq, setSeq] = useState(0)

  useEffect(() => {
    if (!supported) return
    let cancelled = false
    getLedgerHead().then((result) => {
      if (!cancelled) {
        setHead(result.seq > 0 ? result.head : null)
        setSeq(result.seq)
      }
    })
    return () => {
      cancelled = true
    }
  }, [supported])

  const append = useCallback(
    async (receipt: ContestabilityReceipt) => {
      if (!supported) return null
      const result = await appendToLedger(receipt)
      setHead(result.head)
      setSeq(result.seq)
      return result
    },
    [supported],
  )

  const exportNdjson = useCallback(async () => {
    if (!supported) return
    await exportLedgerNdjson()
  }, [supported])

  return { supported, head, seq, append, exportNdjson }
}
