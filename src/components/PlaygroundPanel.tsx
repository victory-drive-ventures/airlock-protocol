// SPDX-License-Identifier: Apache-2.0
import { useEffect, useMemo, useState } from 'react'
import { AlertTriangle, Loader2, ShieldQuestion } from 'lucide-react'
import type { PolicyStatus } from '../hooks/usePolicyEvaluator'
import {
  ACTION_GROUPS,
  ATTESTATION_SCHEMES,
  TAINT_TAGS,
  type Decision,
  type PolicyInput,
} from '../lib/airlock'
import { ACTION_ICONS, TAINT_TAG_STYLES } from '../lib/airlockUi'
import { CircuitBreakerInterlock } from './CircuitBreakerInterlock'
import { CodeBlock } from './CodeBlock'

function Toggle({
  active,
  onClick,
  children,
}: {
  active: boolean
  onClick: () => void
  children: React.ReactNode
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded-full border px-3 py-1.5 font-mono text-xs transition-colors ${
        active
          ? 'border-teal-500/50 bg-teal-500/10 text-teal-300'
          : 'border-zinc-700 text-zinc-400 hover:border-zinc-500'
      }`}
    >
      {children}
    </button>
  )
}

export function PlaygroundPanel({
  status,
  evaluate,
}: {
  status: PolicyStatus
  evaluate: (input: PolicyInput) => Decision | null
}) {
  const [action, setAction] = useState(ACTION_GROUPS[0].actions[0].action)
  const [taintLineage, setTaintLineage] = useState<Set<string>>(new Set())
  const [attestationScheme, setAttestationScheme] = useState('')
  const [amount, setAmount] = useState('')
  const [limit, setLimit] = useState('')

  function toggleTaint(tag: string) {
    setTaintLineage((prev) => {
      const next = new Set(prev)
      if (next.has(tag)) {
        next.delete(tag)
      } else {
        next.add(tag)
      }
      return next
    })
  }

  const input = useMemo(() => {
    const parsedAmount = amount === '' ? undefined : Number(amount)
    const parsedLimit = limit === '' ? undefined : Number(limit)
    return {
      action,
      taint_lineage: Array.from(taintLineage),
      ...(attestationScheme ? { attestation_scheme: attestationScheme } : {}),
      ...(parsedAmount !== undefined && !Number.isNaN(parsedAmount) ? { amount: parsedAmount } : {}),
      ...(parsedLimit !== undefined && !Number.isNaN(parsedLimit) ? { limit: parsedLimit } : {}),
    }
  }, [action, taintLineage, attestationScheme, amount, limit])

  // Timing a real evaluate() call is inherently impure (performance.now()),
  // so it's measured in an effect after render rather than during it.
  const [result, setResult] = useState<{ decision: Decision | null; latencyUs: number }>({
    decision: null,
    latencyUs: 0,
  })

  useEffect(() => {
    if (status.phase !== 'ready') {
      setResult({ decision: null, latencyUs: 0 })
      return
    }
    const t0 = performance.now()
    const decision = evaluate(input)
    const t1 = performance.now()
    setResult({ decision, latencyUs: Math.round((t1 - t0) * 1000) })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.phase, input])

  const { decision, latencyUs } = result

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <section className="flex flex-col gap-5 rounded-2xl border border-zinc-800 bg-panel p-6">
        <h2 className="font-mono text-xs tracking-widest text-zinc-500 uppercase">Request</h2>

        <div className="flex flex-col gap-3">
          <label className="text-sm font-medium text-zinc-300">Capability action</label>
          <div className="flex max-h-80 flex-col gap-4 overflow-y-auto pr-1">
            {ACTION_GROUPS.map((group) => (
              <div key={group.label} className="flex flex-col gap-2">
                <span className="font-mono text-[11px] tracking-widest text-zinc-600 uppercase">
                  {group.label}
                </span>
                {group.actions.map((spec) => {
                  const Icon = ACTION_ICONS[spec.action]
                  const selected = spec.action === action
                  return (
                    <button
                      key={spec.action}
                      type="button"
                      onClick={() => setAction(spec.action)}
                      className={`flex items-start gap-3 rounded-xl border px-3 py-2.5 text-left transition-colors ${
                        selected
                          ? 'border-teal-500/50 bg-teal-500/5'
                          : 'border-zinc-800 hover:border-zinc-700'
                      }`}
                    >
                      <Icon
                        size={18}
                        className={`mt-0.5 shrink-0 ${selected ? 'text-teal-400' : 'text-zinc-500'}`}
                      />
                      <span className="flex flex-col">
                        <span className="font-mono text-sm text-zinc-200">{spec.action}</span>
                        <span className="text-xs text-zinc-500">{spec.description}</span>
                      </span>
                    </button>
                  )
                })}
              </div>
            ))}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <label className="text-sm font-medium text-zinc-300">Taint lineage</label>
          <div className="flex flex-wrap gap-2">
            {TAINT_TAGS.map((tag) => (
              <Toggle key={tag} active={taintLineage.has(tag)} onClick={() => toggleTaint(tag)}>
                {tag}
              </Toggle>
            ))}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <label className="text-sm font-medium text-zinc-300">Attestation scheme</label>
          <div className="flex flex-wrap gap-2">
            <Toggle active={attestationScheme === ''} onClick={() => setAttestationScheme('')}>
              none
            </Toggle>
            {ATTESTATION_SCHEMES.map((scheme) => (
              <Toggle
                key={scheme}
                active={attestationScheme === scheme}
                onClick={() => setAttestationScheme(scheme)}
              >
                {scheme}
              </Toggle>
            ))}
          </div>
        </div>

        <div className="flex gap-3">
          <label className="flex flex-1 flex-col gap-2">
            <span className="text-sm font-medium text-zinc-300">Amount</span>
            <input
              type="number"
              inputMode="decimal"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
              placeholder="e.g. 750"
              className="rounded-xl border border-zinc-800 bg-black/30 px-3 py-2 font-mono text-sm text-zinc-200 outline-none focus:border-teal-500/50"
            />
          </label>
          <label className="flex flex-1 flex-col gap-2">
            <span className="text-sm font-medium text-zinc-300">Limit / cap</span>
            <input
              type="number"
              inputMode="decimal"
              value={limit}
              onChange={(e) => setLimit(e.target.value)}
              placeholder="e.g. 500"
              className="rounded-xl border border-zinc-800 bg-black/30 px-3 py-2 font-mono text-sm text-zinc-200 outline-none focus:border-teal-500/50"
            />
          </label>
        </div>
      </section>

      <section className="flex flex-col gap-5 rounded-2xl border border-zinc-800 bg-panel p-6">
        <h2 className="font-mono text-xs tracking-widest text-zinc-500 uppercase">Decision</h2>

        {status.phase === 'loading' && (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 py-12 text-zinc-500">
            <Loader2 size={28} className="animate-spin" />
            <p className="text-sm">Compiling policy WASM module&hellip;</p>
          </div>
        )}

        {status.phase === 'error' && (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 py-12 text-center text-red-400">
            <AlertTriangle size={28} />
            <p className="text-sm">{status.message}</p>
          </div>
        )}

        {status.phase === 'ready' && decision && (
          <>
            <CircuitBreakerInterlock decision={decision} latencyUs={latencyUs} />

            {decision.output_taint_lineage.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-mono text-zinc-500">output taint &rarr;</span>
                {decision.output_taint_lineage.map((tag) => (
                  <span
                    key={tag}
                    className={`rounded-full border px-2 py-0.5 font-mono ${TAINT_TAG_STYLES[tag] ?? 'border-zinc-700 bg-zinc-900 text-zinc-300'}`}
                  >
                    {tag}
                  </span>
                ))}
              </div>
            )}

            <CodeBlock
              code={JSON.stringify({ input, decision }, null, 2)}
              language="json"
              maxHeight="max-h-72"
            />
          </>
        )}

        {status.phase === 'ready' && !decision && (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 py-12 text-center text-zinc-500">
            <ShieldQuestion size={28} />
            <p className="text-sm">Policy evaluation returned no result for this input.</p>
          </div>
        )}
      </section>
    </div>
  )
}
