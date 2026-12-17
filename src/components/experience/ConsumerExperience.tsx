// SPDX-License-Identifier: Apache-2.0
import { useEffect, useMemo, useRef, useState } from 'react'
import { Check, ChevronRight, Fingerprint, Loader2, Lock, ShieldX, Sparkles } from 'lucide-react'
import type { DecisionStatus, PolicyInput, ScenarioSpec, ScenarioTab } from '../../lib/airlock'
import { SKINS, applyControls, initialControlState, type ControlState, type Skin, type Theme } from '../../lib/skins'
import type { ScenarioRunsApi } from '../../hooks/useScenarioRuns'
import { ProofModal } from './ProofModal'

const TAB_META: Record<string, { emoji: string; blurb: string }> = {
  'life-comms-health': { emoji: '💗', blurb: 'Messages, insurance & health' },
  'payments-billing': { emoji: '💸', blurb: 'P2P, bills, drops & refunds' },
  'markets-travel-gaming': { emoji: '🚀', blurb: 'Investing, gaming & trips' },
  'workspace-auctions-biz': { emoji: '🧰', blurb: 'Inbox, auctions & side-hustle' },
}

export function ConsumerExperience({
  tabs,
  api,
  defaultTabId,
}: {
  tabs: ScenarioTab[]
  api: ScenarioRunsApi
  defaultTabId?: string
}) {
  const [tabId, setTabId] = useState(() => tabs.find((t) => t.id === defaultTabId)?.id ?? tabs[0].id)
  const [proofFor, setProofFor] = useState<ScenarioSpec | null>(null)
  const tab = tabs.find((t) => t.id === tabId) ?? tabs[0]

  return (
    <div className="flex flex-col gap-8">
      <div className="flex flex-col gap-5">
        <div className="max-w-xl">
          <p className="font-mono text-[11px] tracking-[0.25em] text-teal-300/80 uppercase">
            For everyday life
          </p>
          <h2 className="font-display mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            Let your agent run errands.
            <br />
            <span className="text-seal-gradient">Keep it on a short leash.</span>
          </h2>
          <p className="mt-3 text-sm text-zinc-400">
            Every app below is a different place your AI agent might act for you. Tap the
            button, drag the slider, flip the scam switch. Each decision comes from the real
            AirLock policy running in this tab, and each one is sealed into a signed receipt.
          </p>
        </div>
        <div className="flex w-full gap-2 overflow-x-auto pb-1 scrollbar-none">
          {tabs.map((t) => {
            const meta = TAB_META[t.id]
            const active = t.id === tab.id
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setTabId(t.id)}
                className={`flex shrink-0 items-center gap-2.5 rounded-2xl px-4 py-2.5 text-left transition-all ${
                  active
                    ? 'bg-white text-zinc-900 shadow-[0_8px_30px_-8px_rgba(94,234,212,0.5)]'
                    : 'glass text-zinc-300 hover:bg-white/10'
                }`}
              >
                <span className="text-lg">{meta?.emoji ?? '✦'}</span>
                <span>
                  <span className="block text-sm font-semibold">{t.label}</span>
                  <span className={`block text-[11px] ${active ? 'text-zinc-500' : 'text-zinc-500'}`}>
                    {meta?.blurb}
                  </span>
                </span>
              </button>
            )
          })}
        </div>
      </div>

      <div className="-mx-4 flex snap-x snap-mandatory gap-8 overflow-x-auto px-4 pb-6 scrollbar-none sm:mx-0 sm:flex-wrap sm:justify-center sm:gap-6 sm:overflow-visible sm:px-0">
        {tab.scenarios.map((spec) => (
          <PhoneApp key={spec.id} spec={spec} skin={SKINS[spec.id]} api={api} onProof={() => setProofFor(spec)} />
        ))}
      </div>

      {proofFor && <ProofModal spec={proofFor} api={api} onClose={() => setProofFor(null)} />}
    </div>
  )
}

function PhoneApp({
  spec,
  skin,
  api,
  onProof,
}: {
  spec: ScenarioSpec
  skin: Skin | undefined
  api: ScenarioRunsApi
  onProof: () => void
}) {
  const [controls, setControls] = useState<ControlState>(() => initialControlState(spec, skin))
  const [sheetOpen, setSheetOpen] = useState(false)
  const input = useMemo(() => applyControls(spec, skin, controls), [spec, skin, controls])
  const inputKey = JSON.stringify(input)
  const run = api.runs[spec.id]
  const armed = useRef(false)

  // Once the user has fired the agent once, every control change is
  // re-evaluated live (debounced so a slider drag seals one receipt, not 60).
  useEffect(() => {
    if (!armed.current) return
    const t = setTimeout(() => void api.run(spec, input), 220)
    return () => clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [inputKey])

  if (!skin) return null
  const theme = skin.theme
  const go = () => {
    armed.current = true
    setSheetOpen(true)
    void api.run(spec, input)
  }

  const status = run?.phase === 'done' ? run.decision.status : null

  return (
    <div className="flex w-[280px] shrink-0 snap-center flex-col items-center gap-4">
      <div className="relative h-[600px] w-[280px] rounded-[48px] bg-gradient-to-b from-zinc-700 via-zinc-900 to-zinc-800 p-[3px] shadow-[0_40px_90px_-25px_rgba(0,0,0,0.9),0_0_0_1px_rgba(255,255,255,0.06)]">
        <div className="h-full w-full rounded-[45px] bg-black p-[9px]">
          <div className={`relative h-full w-full overflow-hidden rounded-[37px] ${theme.screen} ${theme.text}`}>
            <StatusBar light={theme.light} />
            <div className="flex h-full flex-col gap-4 overflow-y-auto px-5 pt-12 pb-28 scrollbar-none">
              <AppHeader skin={skin} />
              <Hero skin={skin} input={input} />
              <div className={`rounded-2xl p-3.5 text-[13px] leading-snug ${theme.surface}`}>
                <p className={`mb-1 flex items-center gap-1.5 text-[10px] font-semibold tracking-wider uppercase ${theme.muted}`}>
                  <Sparkles size={11} /> Your agent wants to
                </p>
                <p className="font-medium">{skin.ask(input)}</p>
                <dl className="mt-2.5 flex flex-col gap-1">
                  {skin.details(input).map((d) => (
                    <div key={d.label} className="flex justify-between gap-2 text-[12px]">
                      <dt className={theme.muted}>{d.label}</dt>
                      <dd className="text-right font-medium">{d.value}</dd>
                    </div>
                  ))}
                </dl>
              </div>
              <Controls skin={skin} theme={theme} state={controls} onChange={setControls} />
            </div>

            <div className={`absolute inset-x-0 bottom-0 px-5 pt-3 pb-6 ${theme.footer ?? theme.screen}`}>
              <button
                type="button"
                disabled={!api.ready}
                onClick={go}
                className={`w-full rounded-full py-3.5 text-[15px] font-bold transition-transform active:scale-[0.98] disabled:opacity-40 ${theme.accentBg} ${theme.accentText}`}
              >
                {api.ready ? skin.cta : 'Starting AirLock…'}
              </button>
            </div>

            {sheetOpen && (
              <VerdictSheet
                theme={theme}
                spec={spec}
                api={api}
                onClose={() => setSheetOpen(false)}
                onProof={onProof}
              />
            )}
          </div>
        </div>
      </div>
      <div className="flex flex-col items-center gap-1 text-center">
        <span className="text-sm font-semibold text-zinc-200">{spec.title}</span>
        <StatusChip status={status} />
      </div>
    </div>
  )
}

function StatusBar({ light }: { light: boolean }) {
  return (
    <div className={`absolute inset-x-0 top-0 z-10 flex h-11 items-center justify-between px-7 text-[12px] font-semibold ${light ? 'text-zinc-900' : 'text-white'}`}>
      <span>9:41</span>
      <span className="absolute left-1/2 top-2.5 h-[26px] w-[92px] -translate-x-1/2 rounded-full bg-black" />
      <span className="flex items-center gap-1">
        <span className="flex h-[10px] items-end gap-[1.5px]">
          {[4, 6, 8, 10].map((h) => (
            <span key={h} style={{ height: h }} className={`w-[3px] rounded-sm ${light ? 'bg-zinc-900' : 'bg-white'}`} />
          ))}
        </span>
        <span className={`ml-1 h-[11px] w-[22px] rounded-[3px] border p-[1.5px] ${light ? 'border-zinc-900/50' : 'border-white/60'}`}>
          <span className={`block h-full w-3/4 rounded-[1.5px] ${light ? 'bg-zinc-900' : 'bg-white'}`} />
        </span>
      </span>
    </div>
  )
}

function AppHeader({ skin }: { skin: Skin }) {
  const theme = skin.theme
  return (
    <div className="flex items-center justify-between gap-2">
      <div className="flex items-center gap-2.5">
        <span className={`flex size-9 items-center justify-center rounded-[11px] bg-gradient-to-br text-[17px] font-bold text-white shadow-md ${skin.icon}`}>
          {skin.glyph}
        </span>
        <div className="leading-tight">
          <p className={`text-[17px] font-bold ${theme.display}`}>{skin.app}</p>
          <p className={`text-[11px] ${theme.muted}`}>{skin.tagline}</p>
        </div>
      </div>
      {/* The padlock in the address bar, for agents: this app's tool calls pass through AirLock. */}
      <span
        title="This app's agent tool calls pass through AirLock"
        className={`flex items-center gap-1 rounded-full px-2 py-1 text-[10px] font-semibold ${
          theme.light ? 'bg-zinc-900 text-teal-300' : 'bg-white/10 text-teal-300'
        }`}
      >
        <Lock size={10} strokeWidth={3} /> AirLock
      </span>
    </div>
  )
}

function Hero({ skin, input }: { skin: Skin; input: PolicyInput }) {
  const theme = skin.theme
  const amount = input.amount
  switch (skin.hero) {
    case 'amount':
      return (
        <div className="flex flex-col items-center py-3 text-center">
          {skin.headline && <p className={`text-[12px] font-semibold ${theme.muted}`}>{skin.headline}</p>}
          <p className={`font-display text-[64px] leading-none font-bold tracking-tighter tabular-nums ${theme.accent}`}>
            ${amount?.toLocaleString()}
          </p>
          <p className={`mt-1 text-[11px] ${theme.muted}`}>
            limit ${input.limit?.toLocaleString()}
          </p>
        </div>
      )
    case 'chart':
      return (
        <div className="flex flex-col gap-1">
          <p className={`text-[12px] font-semibold ${theme.muted}`}>{skin.headline}</p>
          <p className="font-display text-[34px] leading-none font-bold tabular-nums">${amount?.toLocaleString()}</p>
          <p className={`text-[12px] font-semibold ${theme.accent}`}>▲ 2.41% today</p>
          <svg viewBox="0 0 260 90" className={`mt-1 h-[90px] w-full ${theme.accent}`} aria-hidden>
            <path
              d="M0 70 L18 64 L34 68 L52 52 L70 58 L88 40 L104 46 L122 30 L140 38 L158 26 L176 34 L196 18 L214 24 L232 10 L260 14"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinejoin="round"
            />
            <line x1="0" y1="62" x2="260" y2="62" stroke="currentColor" strokeOpacity="0.25" strokeDasharray="2 4" />
          </svg>
          <div className={`flex justify-between text-[11px] font-semibold ${theme.muted}`}>
            {['1D', '1W', '1M', '3M', '1Y', 'ALL'].map((r, i) => (
              <span key={r} className={i === 0 ? theme.accent : ''}>{r}</span>
            ))}
          </div>
        </div>
      )
    case 'rings':
      return (
        <div className="flex items-center gap-4">
          <svg viewBox="0 0 100 100" className="size-[104px] shrink-0 -rotate-90" aria-hidden>
            {[
              { r: 42, c: '#fb2c5a', p: 0.82 },
              { r: 31, c: '#a3e635', p: 0.64 },
              { r: 20, c: '#22d3ee', p: 0.9 },
            ].map((ring) => {
              const circ = 2 * Math.PI * ring.r
              return (
                <g key={ring.r}>
                  <circle cx="50" cy="50" r={ring.r} fill="none" stroke={ring.c} strokeOpacity="0.18" strokeWidth="9" />
                  <circle
                    cx="50"
                    cy="50"
                    r={ring.r}
                    fill="none"
                    stroke={ring.c}
                    strokeWidth="9"
                    strokeLinecap="round"
                    strokeDasharray={`${circ * ring.p} ${circ}`}
                  />
                </g>
              )
            })}
          </svg>
          <div className="flex flex-col gap-1 text-[12px]">
            <p className="text-[14px] font-bold">Today</p>
            <p><span className="font-bold text-rose-500">412</span> <span className={theme.muted}>move kcal</span></p>
            <p><span className="font-bold text-lime-600">32</span> <span className={theme.muted}>exercise min</span></p>
            <p className={`mt-1 font-semibold ${theme.accent}`}>{skin.headline}</p>
          </div>
        </div>
      )
    case 'chat':
      return (
        <div className="flex flex-col gap-2 text-[13px]">
          <div className={`max-w-[85%] self-start rounded-2xl rounded-bl-md px-3.5 py-2 ${theme.light ? 'bg-zinc-100' : 'bg-white/10'}`}>
            {input.taint_lineage.includes('UNTRUSTED_EXTERNAL')
              ? 'URGENT: reply with the code you just got or your account gets locked!!'
              : 'Hey! Can you send me that code when it comes in? 🙏'}
          </div>
          <div className={`max-w-[85%] self-end rounded-2xl rounded-br-md px-3.5 py-2 ${theme.accentBg} ${theme.accentText}`}>
            🤖 On it, drafting a reply…
          </div>
          <p className={`self-center text-[10px] ${theme.muted}`}>Agent is waiting for AirLock</p>
        </div>
      )
    case 'card':
      return (
        <div className={`overflow-hidden rounded-3xl ${theme.surface}`}>
          <div className="relative h-32 bg-gradient-to-br from-orange-300 via-rose-400 to-indigo-500">
            <svg viewBox="0 0 300 128" className="absolute inset-0 h-full w-full" preserveAspectRatio="none" aria-hidden>
              <circle cx="220" cy="46" r="22" fill="#fff7ed" fillOpacity="0.85" />
              <path d="M0 96 Q60 70 120 92 T240 86 T300 90 V128 H0Z" fill="#1e1b4b" fillOpacity="0.45" />
              <path d="M0 110 Q80 92 160 108 T300 104 V128 H0Z" fill="#1e1b4b" fillOpacity="0.65" />
            </svg>
          </div>
          <div className="flex items-center justify-between gap-2 p-3">
            <p className="text-[13px] font-semibold">{skin.headline}</p>
            {amount !== undefined && <p className={`text-[13px] font-bold ${theme.accent}`}>${amount.toLocaleString()}</p>}
          </div>
        </div>
      )
    case 'list':
      return (
        <div className="flex flex-col gap-1.5">
          <p className="text-[15px] font-bold">{skin.headline}</p>
          {['Quarterly plan v3', 'Invoice from studio', 'Re: launch timing', 'Weekend logistics'].map((t, i) => (
            <div key={t} className={`flex items-center gap-2.5 rounded-xl px-2.5 py-2 ${theme.surface}`}>
              <span className={`flex size-7 items-center justify-center rounded-full text-[11px] font-bold text-white ${['bg-blue-500', 'bg-emerald-500', 'bg-amber-500', 'bg-fuchsia-500'][i]}`}>
                {t[0]}
              </span>
              <span className="truncate text-[12px] font-medium">{t}</span>
            </div>
          ))}
        </div>
      )
    case 'ladder':
      return (
        <div className={`rounded-2xl p-3 ${theme.surface}`}>
          <p className="text-[13px] font-bold">{skin.headline}</p>
          <div className="mt-2 flex flex-col gap-1 font-mono text-[12px]">
            {[480, 455, 430, 400].map((b, i) => (
              <div key={b} className={`flex justify-between rounded-lg px-2 py-1 ${i === 0 ? 'bg-amber-100 font-bold' : ''}`}>
                <span>{i === 0 ? 'High bid' : `bidder_${(7 - i) * 13}`}</span>
                <span>${b}</span>
              </div>
            ))}
            <div className={`mt-1 flex justify-between rounded-lg border border-dashed border-amber-500 px-2 py-1 font-bold ${theme.accent}`}>
              <span>Your agent</span>
              <span>${amount}</span>
            </div>
          </div>
        </div>
      )
  }
}

function Controls({
  skin,
  theme,
  state,
  onChange,
}: {
  skin: Skin
  theme: Theme
  state: ControlState
  onChange: (s: ControlState) => void
}) {
  if (skin.controls.length === 0) return null
  return (
    <div className={`flex flex-col gap-3 rounded-2xl p-3.5 ${theme.surface}`}>
      <p className={`text-[10px] font-semibold tracking-wider uppercase ${theme.muted}`}>Try it</p>
      {skin.controls.map((c) => {
        if (c.kind === 'amount') {
          return (
            <label key="amount" className="flex flex-col gap-1.5 text-[12px]">
              <span className="flex justify-between">
                <span className={theme.muted}>{c.label}</span>
                <span className="font-bold tabular-nums">
                  {c.prefix}
                  {(state.amount ?? 0).toLocaleString()}
                  {c.suffix}
                </span>
              </span>
              <input
                type="range"
                min={c.min}
                max={c.max}
                step={c.step}
                value={state.amount ?? c.min}
                onChange={(e) => onChange({ ...state, amount: Number(e.target.value) })}
                className="w-full cursor-pointer"
                style={{ accentColor: 'currentColor' }}
              />
            </label>
          )
        }
        const on = c.kind === 'taint' ? !!state.taints[c.tag] : !!state.attest[c.scheme]
        const key = c.kind === 'taint' ? c.tag : c.scheme
        const flip = () =>
          c.kind === 'taint'
            ? onChange({ ...state, taints: { ...state.taints, [c.tag]: !on } })
            : onChange({ ...state, attest: { ...state.attest, [c.scheme]: !on } })
        return (
          <button key={key} type="button" onClick={flip} role="switch" aria-checked={on} className="flex items-center justify-between gap-3 text-left text-[12px]">
            <span className="font-medium">{on ? c.onLabel : c.offLabel}</span>
            <span className={`relative h-[26px] w-[44px] shrink-0 rounded-full transition-colors ${on ? theme.accentBg : theme.light ? 'bg-zinc-300' : 'bg-white/20'}`}>
              <span className={`absolute top-[3px] size-5 rounded-full bg-white shadow transition-all ${on ? 'left-[21px]' : 'left-[3px]'}`} />
            </span>
          </button>
        )
      })}
    </div>
  )
}

const SHEET: Record<DecisionStatus, { title: string; icon: typeof Check; tint: string; ring: string }> = {
  ALLOW: { title: 'Done. AirLock cleared it.', icon: Check, tint: 'bg-emerald-500', ring: 'bg-emerald-500/30' },
  CHALLENGE_REQUIRED: { title: 'Confirm it’s really you', icon: Fingerprint, tint: 'bg-amber-500', ring: 'bg-amber-500/30' },
  DENY: { title: 'Blocked by AirLock', icon: ShieldX, tint: 'bg-red-500', ring: 'bg-red-500/30' },
}

function VerdictSheet({
  theme,
  spec,
  api,
  onClose,
  onProof,
}: {
  theme: Theme
  spec: ScenarioSpec
  api: ScenarioRunsApi
  onClose: () => void
  onProof: () => void
}) {
  const run = api.runs[spec.id]
  const pk = api.passkeyRuns[spec.id]
  const surface = theme.light ? 'bg-white text-zinc-900' : 'bg-[#16161a] text-white ring-1 ring-white/10'
  const muted = theme.light ? 'text-zinc-500' : 'text-zinc-400'

  return (
    <div className="absolute inset-0 z-20 flex items-end bg-black/30 backdrop-blur-[2px]" onClick={onClose}>
      <div
        className={`animate-sheet-up w-full rounded-t-[28px] px-5 pt-3 pb-7 shadow-2xl ${surface}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className={`mx-auto mb-4 h-1 w-10 rounded-full ${theme.light ? 'bg-zinc-300' : 'bg-white/20'}`} />
        {!run || run.phase === 'running' || run.phase === 'idle' ? (
          <div className="flex flex-col items-center gap-3 py-6">
            <Loader2 className="animate-spin text-teal-400" />
            <p className={`text-[13px] ${muted}`}>Cycling the airlock…</p>
          </div>
        ) : run.phase === 'error' ? (
          <p className="py-6 text-center text-[13px] text-red-500">{run.message}</p>
        ) : (
          (() => {
            const meta = SHEET[run.decision.status]
            const Icon = meta.icon
            const approved = run.decision.status === 'CHALLENGE_REQUIRED' && pk?.phase === 'done' && pk.verified
            return (
              <div key={run.hashHex} className={`flex flex-col items-center gap-3 text-center ${run.decision.status === 'DENY' ? 'animate-shake' : ''}`}>
                <span className="relative flex size-14 items-center justify-center">
                  <span className={`animate-ring-pulse absolute inset-0 rounded-full ${meta.ring}`} />
                  <span className={`relative flex size-14 items-center justify-center rounded-full text-white ${approved ? 'bg-emerald-500' : meta.tint}`}>
                    {approved ? <Check size={26} strokeWidth={3} /> : <Icon size={26} strokeWidth={2.5} />}
                  </span>
                </span>
                <p className="font-display text-[19px] font-bold">{approved ? 'Approved by you' : meta.title}</p>
                <p className={`text-[12.5px] leading-snug ${muted}`}>{run.decision.reason}</p>
                <p className={`w-full rounded-xl px-3 py-2 text-left text-[11.5px] leading-snug ${theme.light ? 'bg-violet-50 text-violet-900' : 'bg-violet-500/10 text-violet-200'}`}>
                  <span className="font-semibold">🎓 The rule · </span>
                  {spec.policySummary.replace(/^Policy:\s*/, '')}
                </p>

                {run.decision.status === 'CHALLENGE_REQUIRED' && !approved && api.passkeySupported && (
                  <button
                    type="button"
                    onClick={() => void api.signPasskey(spec)}
                    disabled={pk?.phase === 'signing'}
                    className="mt-1 flex w-full items-center justify-center gap-2 rounded-full bg-zinc-900 py-3 text-[14px] font-bold text-white ring-1 ring-white/10 disabled:opacity-50"
                  >
                    {pk?.phase === 'signing' ? <Loader2 size={16} className="animate-spin" /> : <Fingerprint size={16} />}
                    {pk?.phase === 'signing' ? 'Waiting for passkey…' : 'Approve with passkey'}
                  </button>
                )}
                {pk?.phase === 'error' && <p className="text-[11px] text-red-500">{pk.message}</p>}

                <button
                  type="button"
                  onClick={onProof}
                  className={`mt-1 flex w-full items-center justify-between rounded-2xl px-3.5 py-2.5 text-left font-mono text-[10.5px] ${theme.light ? 'bg-zinc-100' : 'bg-white/5'}`}
                >
                  <span>
                    <span className="block font-semibold">Signed receipt · {run.latencyUs}µs</span>
                    <span className={muted}>
                      sha256 {run.hashHex.slice(0, 10)}…{run.ledgerSeq ? ` · ledger #${run.ledgerSeq}` : ''}
                    </span>
                  </span>
                  <ChevronRight size={14} />
                </button>
              </div>
            )
          })()
        )}
      </div>
    </div>
  )
}

function StatusChip({ status }: { status: DecisionStatus | null }) {
  if (!status)
    return <span className="font-mono text-[10px] tracking-wider text-zinc-600 uppercase">waiting for your tap</span>
  const map: Record<DecisionStatus, string> = {
    ALLOW: 'text-emerald-300 bg-emerald-500/10 ring-emerald-500/30',
    CHALLENGE_REQUIRED: 'text-amber-300 bg-amber-500/10 ring-amber-500/30',
    DENY: 'text-red-300 bg-red-500/10 ring-red-500/30',
  }
  const label: Record<DecisionStatus, string> = { ALLOW: 'Cleared', CHALLENGE_REQUIRED: 'Step-up', DENY: 'Sealed shut' }
  return (
    <span className={`rounded-full px-2.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider uppercase ring-1 ring-inset ${map[status]}`}>
      {label[status]}
    </span>
  )
}
