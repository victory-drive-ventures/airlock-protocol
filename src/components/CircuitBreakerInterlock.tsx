// SPDX-License-Identifier: Apache-2.0
import type { Decision, DecisionStatus } from '../lib/airlock'
import { BLAST_RADIUS_STYLES } from '../lib/airlockUi'

interface InterlockMeta {
  primary: string
  secondary: string
  frame: string
  track: string
  knob: string
  knobPos: string
  text: string
}

/**
 * A hardware circuit-breaker reads as a single physical fact (open or
 * latched) faster than a text badge does -- the lever position is legible
 * even before the label is read, and the amber "guarded" midpoint visually
 * explains why a passkey step-up is about to be asked for.
 */
const INTERLOCK_META: Record<DecisionStatus, InterlockMeta> = {
  ALLOW: {
    primary: 'LATCHED',
    secondary: 'CLEARED',
    frame: 'border-emerald-500/30 bg-emerald-500/[0.04]',
    track: 'border-emerald-500/40 bg-emerald-950/70',
    // bg-emerald-500 is Tailwind's #10B981 -- the exact emerald this interlock's LATCHED/CLEARED state specifies.
    knob: 'bg-emerald-500 shadow-[0_0_12px_2px_rgba(16,185,129,0.55)]',
    knobPos: 'top-1',
    text: 'text-emerald-300',
  },
  CHALLENGE_REQUIRED: {
    primary: 'GUARDED',
    secondary: 'PASSKEY STEP-UP',
    frame: 'border-amber-500/30 bg-amber-500/[0.04]',
    track: 'border-amber-500/40 bg-amber-950/70',
    // bg-amber-500 is Tailwind's #F59E0B -- the exact amber this interlock's GUARDED/PASSKEY STEP-UP state specifies.
    knob: 'bg-amber-500 shadow-[0_0_12px_2px_rgba(245,158,11,0.55)] animate-pulse',
    knobPos: 'top-1/2 -translate-y-1/2',
    text: 'text-amber-300',
  },
  DENY: {
    primary: 'OPEN',
    secondary: 'BLOCKED',
    frame: 'border-red-500/30 bg-red-500/[0.04]',
    track: 'border-red-500/40 bg-red-950/70',
    // bg-red-500 is Tailwind's #EF4444 -- the exact crimson this interlock's OPEN/BLOCKED state specifies.
    knob: 'bg-red-500 shadow-[0_0_12px_2px_rgba(239,68,68,0.55)]',
    knobPos: 'bottom-1',
    text: 'text-red-300',
  },
}

export function CircuitBreakerInterlock({
  decision,
  latencyUs,
}: {
  decision: Decision
  latencyUs: number
}) {
  const meta = INTERLOCK_META[decision.status]

  return (
    <div className={`flex flex-wrap items-center gap-4 rounded-xl border p-4 ${meta.frame}`}>
      <div
        className={`relative h-14 w-7 shrink-0 rounded-full border-2 ${meta.track}`}
        role="img"
        aria-label={`Interlock ${meta.primary}, ${meta.secondary}`}
      >
        <span
          className={`absolute left-1/2 size-5 -translate-x-1/2 rounded-full transition-all duration-300 ${meta.knob} ${meta.knobPos}`}
        />
      </div>

      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`font-mono text-sm font-bold tracking-wide ${meta.text}`}>
            {meta.primary}
          </span>
          <span className="font-mono text-[11px] tracking-widest text-zinc-500">
            &middot; {meta.secondary}
          </span>
          <span
            className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${BLAST_RADIUS_STYLES[decision.blast_radius]}`}
          >
            {decision.blast_radius}
          </span>
        </div>
        <p className="text-xs text-zinc-400">{decision.reason}</p>
      </div>

      <div className="shrink-0 rounded-lg border border-zinc-700/80 bg-zinc-950 px-3 py-1.5 text-right">
        <div className="font-mono text-[9px] tracking-widest text-zinc-600 uppercase">
          policy.wasm
        </div>
        <div className={`font-mono text-sm font-semibold tabular-nums ${meta.text}`}>
          {latencyUs}&micro;s
        </div>
      </div>
    </div>
  )
}
