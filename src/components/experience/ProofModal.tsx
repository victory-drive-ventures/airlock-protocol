// SPDX-License-Identifier: Apache-2.0
import { useEffect } from 'react'
import { Info, X } from 'lucide-react'
import type { ScenarioSpec } from '../../lib/airlock'
import { TAINT_TAG_STYLES } from '../../lib/airlockUi'
import { canonicalForDisplay, type ScenarioRunsApi } from '../../hooks/useScenarioRuns'
import { CircuitBreakerInterlock } from '../CircuitBreakerInterlock'
import { WalletReceipt } from '../WalletReceipt'

/**
 * The cryptographic "back of the receipt" -- the same proof view for every
 * persona: interlock state, trust-boundary note, output taint, and the
 * signed Contestability Receipt with tamper / passkey / download controls.
 */
export function ProofModal({
  spec,
  api,
  onClose,
}: {
  spec: ScenarioSpec
  api: ScenarioRunsApi
  onClose: () => void
}) {
  const run = api.runs[spec.id]

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/70 p-0 backdrop-blur-sm sm:items-center sm:p-6"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={`Proof for ${spec.title}`}
    >
      <div
        className="animate-airlock-in flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-t-3xl border border-white/10 bg-[#0a0c12] text-zinc-100 shadow-2xl shadow-black sm:rounded-3xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3 border-b border-white/5 px-5 py-4">
          <div>
            <p className="font-mono text-[10px] tracking-[0.2em] text-teal-300/80 uppercase">
              Contestability receipt
            </p>
            <h3 className="font-display text-lg font-semibold">{spec.title}</h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-full border border-white/10 p-2 text-zinc-400 transition-colors hover:text-white"
          >
            <X size={16} />
          </button>
        </div>

        <div className="flex flex-col gap-4 overflow-y-auto p-5">
          {run?.phase !== 'done' ? (
            <p className="font-mono text-xs text-zinc-500">No decision sealed yet. Run it first.</p>
          ) : (
            <>
              <CircuitBreakerInterlock decision={run.decision} latencyUs={run.latencyUs} />
              {spec.note && (
                <div className="flex items-start gap-2 rounded-xl border border-violet-500/30 bg-violet-500/[0.05] p-3 text-xs text-violet-200">
                  <Info size={14} className="mt-0.5 shrink-0 text-violet-400" />
                  <span>{spec.note}</span>
                </div>
              )}
              {run.decision.output_taint_lineage.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono text-zinc-500">output taint &rarr;</span>
                  {run.decision.output_taint_lineage.map((tag) => (
                    <span
                      key={tag}
                      className={`rounded-full border px-2 py-0.5 font-mono ${TAINT_TAG_STYLES[tag] ?? 'border-zinc-700 bg-zinc-900 text-zinc-300'}`}
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              )}
              <WalletReceipt
                input={run.input}
                decision={run.decision}
                canonical={canonicalForDisplay(run)}
                hashHex={run.hashHex}
                signatureB64={run.signatureB64}
                tampered={run.tampered}
                verified={run.verified}
                ledgerSeq={run.ledgerSeq}
                ledgerHead={run.ledgerHead}
                passkeyRun={api.passkeyRuns[spec.id] ?? { phase: 'idle' }}
                passkeySupported={api.passkeySupported}
                onSignPasskey={() => void api.signPasskey(spec)}
                onDownload={() => api.download(spec)}
                onToggleTamper={() => void api.toggleTamper(spec)}
              />
            </>
          )}
        </div>
      </div>
    </div>
  )
}
