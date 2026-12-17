// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react'
import {
  ArrowUpRight,
  Building,
  CheckCircle2,
  ChevronRight,
  CircleDashed,
  Fingerprint,
  Loader2,
  Lock,
  PlayCircle,
  ShieldCheck,
  ShieldX,
} from 'lucide-react'
import type { DecisionStatus, ScenarioSpec, ScenarioTab } from '../../lib/airlock'
import { ACTION_ICONS, deriveAgentLabel } from '../../lib/airlockUi'
import type { ScenarioRunsApi } from '../../hooks/useScenarioRuns'
import { ProofModal } from './ProofModal'

const STATUS: Record<DecisionStatus, { label: string; cls: string; icon: typeof CheckCircle2 }> = {
  ALLOW: { label: 'Released', cls: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20', icon: CheckCircle2 },
  CHALLENGE_REQUIRED: { label: 'Needs approval', cls: 'bg-amber-50 text-amber-800 ring-amber-600/20', icon: Fingerprint },
  DENY: { label: 'Blocked', cls: 'bg-red-50 text-red-700 ring-red-600/20', icon: ShieldX },
}

/**
 * SOLO LLC & SMB lens: a business-banking console. Agent actions surface the
 * way pending payments do in a commercial banking portal -- an approvals
 * queue with dual-control, limits, and an audit trail -- because that is the
 * mental model an owner-operator already trusts with money.
 */
export function BusinessExperience({
  tabs,
  api,
  defaultTabId,
}: {
  tabs: ScenarioTab[]
  api: ScenarioRunsApi
  defaultTabId?: string
}) {
  const [tabId, setTabId] = useState(() => tabs.find((t) => t.id === defaultTabId)?.id ?? tabs[0].id)
  const tab = tabs.find((t) => t.id === tabId) ?? tabs[0]
  const [selectedId, setSelectedId] = useState<string>(tab.scenarios[0].id)
  const [proofFor, setProofFor] = useState<ScenarioSpec | null>(null)
  const selected = tab.scenarios.find((s) => s.id === selectedId) ?? tab.scenarios[0]

  const { ready, runMany } = api
  useEffect(() => {
    if (ready) runMany(tab.scenarios)
  }, [ready, tab, runMany])

  const all = tabs.flatMap((t) => t.scenarios)
  const done = all.map((s) => api.runs[s.id]).filter((r) => r?.phase === 'done')
  const count = (st: DecisionStatus) => done.filter((r) => r.phase === 'done' && r.decision.status === st).length

  return (
    <div className="overflow-hidden rounded-[28px] bg-[#f3f5f9] text-slate-900 shadow-[0_40px_120px_-40px_rgba(56,189,248,0.35)] ring-1 ring-white/10">
      {/* Top bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0b1f3a] px-6 py-3.5 text-white">
        <div className="flex items-center gap-3">
          <span className="flex size-8 items-center justify-center rounded-md bg-white text-[#0b1f3a]">
            <Building size={17} strokeWidth={2.5} />
          </span>
          <div className="leading-tight">
            <p className="text-[15px] font-semibold tracking-tight">Meridian Works LLC</p>
            <p className="text-[11px] text-sky-200/70">Business operations · AirLock agent controls</p>
          </div>
        </div>
        <div className="flex items-center gap-2 text-[12px]">
          <span className="flex items-center gap-1.5 rounded-md bg-white/10 px-2.5 py-1.5">
            <Lock size={12} className="text-teal-300" /> Dual control on
          </span>
          <span className="hidden rounded-md bg-white/10 px-2.5 py-1.5 sm:inline">Owner · Admin</span>
        </div>
      </div>

      {/* KPIs */}
      <div className="grid grid-cols-2 gap-px bg-slate-200 md:grid-cols-4">
        <Kpi label="Agent actions reviewed" value={String(done.length)} sub={`of ${all.length} configured`} />
        <Kpi label="Released automatically" value={String(count('ALLOW'))} sub="inside your limits" tone="text-emerald-700" />
        <Kpi label="Waiting on you" value={String(count('CHALLENGE_REQUIRED'))} sub="passkey approval" tone="text-amber-700" />
        <Kpi label="Blocked by AirLock" value={String(count('DENY'))} sub="never reached the tool" tone="text-red-700" />
      </div>

      <div className="grid lg:grid-cols-[220px_1fr_360px]">
        {/* Sidebar */}
        <nav className="flex gap-1 overflow-x-auto border-b border-slate-200 bg-white p-3 lg:flex-col lg:border-r lg:border-b-0">
          <p className="hidden px-3 pt-1 pb-2 text-[10px] font-semibold tracking-wider text-slate-400 uppercase lg:block">
            Agent workflows
          </p>
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setTabId(t.id)
                setSelectedId(t.scenarios[0].id)
              }}
              className={`shrink-0 rounded-lg px-3 py-2 text-left text-[13px] font-medium transition-colors ${
                t.id === tab.id ? 'bg-[#e8f0fb] text-[#0b3a75]' : 'text-slate-600 hover:bg-slate-50'
              }`}
            >
              {t.label}
            </button>
          ))}
        </nav>

        {/* Queue */}
        <div className="flex flex-col bg-white lg:border-r lg:border-slate-200">
          <div className="flex items-center justify-between gap-3 border-b border-slate-200 px-5 py-3">
            <div>
              <p className="text-[15px] font-semibold">Agent approvals</p>
              <p className="text-[12px] text-slate-500">Every tool call your agents attempt, checked before it executes.</p>
            </div>
            <button
              type="button"
              disabled={!api.ready}
              onClick={() => api.runMany(tab.scenarios)}
              className="flex shrink-0 items-center gap-1.5 rounded-md bg-[#0b3a75] px-3 py-1.5 text-[12px] font-semibold text-white disabled:opacity-40"
            >
              <PlayCircle size={14} /> Re-check all
            </button>
          </div>
          <div className="hidden grid-cols-[1fr_110px_120px] gap-3 border-b border-slate-100 px-5 py-2 text-[10px] font-semibold tracking-wider text-slate-400 uppercase md:grid">
            <span>Request</span>
            <span className="text-right">Amount</span>
            <span className="text-right">Status</span>
          </div>
          <ul>
            {tab.scenarios.map((spec) => {
              const run = api.runs[spec.id]
              const Icon = ACTION_ICONS[spec.input.action]
              const st = run?.phase === 'done' ? STATUS[run.decision.status] : null
              const active = spec.id === selected.id
              return (
                <li key={spec.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(spec.id)}
                    className={`grid w-full grid-cols-[1fr_auto] items-center gap-3 border-b border-slate-100 px-5 py-3.5 text-left transition-colors md:grid-cols-[1fr_110px_120px] ${
                      active ? 'bg-[#f5f9ff]' : 'hover:bg-slate-50'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-3">
                      <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-slate-100 text-[#0b3a75]">
                        {Icon && <Icon size={16} />}
                      </span>
                      <span className="min-w-0">
                        <span className="block truncate text-[13.5px] font-semibold">{spec.title}</span>
                        <span className="block truncate text-[12px] text-slate-500">{deriveAgentLabel(spec.input.action)}</span>
                      </span>
                    </span>
                    <span className="hidden text-right text-[13px] font-semibold tabular-nums md:block">
                      {spec.input.amount !== undefined ? `$${spec.input.amount.toLocaleString()}.00` : '—'}
                    </span>
                    <span className="flex justify-end">
                      {st ? (
                        <span className={`flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ring-inset ${st.cls}`}>
                          <st.icon size={11} /> {st.label}
                        </span>
                      ) : (
                        <CircleDashed size={14} className="animate-spin text-slate-300" />
                      )}
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
          <p className="mt-auto flex items-center gap-1.5 px-5 py-3 text-[11px] text-slate-400">
            <ShieldCheck size={12} /> Decisions are evaluated on this device by policy.wasm. No server sees them.
          </p>
        </div>

        {/* Detail */}
        <DetailPane spec={selected} api={api} onProof={() => setProofFor(selected)} />
      </div>

      {proofFor && <ProofModal spec={proofFor} api={api} onClose={() => setProofFor(null)} />}
    </div>
  )
}

function Kpi({ label, value, sub, tone = 'text-slate-900' }: { label: string; value: string; sub: string; tone?: string }) {
  return (
    <div className="bg-white px-5 py-4">
      <p className="text-[11px] font-medium text-slate-500">{label}</p>
      <p className={`mt-1 text-[26px] leading-none font-semibold tabular-nums ${tone}`}>{value}</p>
      <p className="mt-1 text-[11px] text-slate-400">{sub}</p>
    </div>
  )
}

function DetailPane({ spec, api, onProof }: { spec: ScenarioSpec; api: ScenarioRunsApi; onProof: () => void }) {
  const run = api.runs[spec.id]
  const pk = api.passkeyRuns[spec.id]

  return (
    <aside className="flex flex-col gap-4 bg-[#f8fafc] p-5">
      <div>
        <p className="text-[10px] font-semibold tracking-wider text-slate-400 uppercase">Request details</p>
        <p className="mt-1 text-[17px] font-semibold">{spec.title}</p>
        <p className="mt-1 text-[12.5px] text-slate-500">{spec.description}</p>
      </div>

      <dl className="divide-y divide-slate-200 rounded-xl bg-white text-[12.5px] ring-1 ring-slate-200">
        <Field label="Initiated by" value={deriveAgentLabel(spec.input.action)} />
        <Field label="Tool call" value={spec.input.action} mono />
        {spec.input.amount !== undefined && <Field label="Amount" value={`$${spec.input.amount.toLocaleString()}.00`} />}
        {spec.input.limit !== undefined && <Field label="Your limit" value={`$${spec.input.limit.toLocaleString()}.00`} />}
        <Field label="Data lineage" value={spec.input.taint_lineage.length ? spec.input.taint_lineage.join(', ') : 'Clean'} mono />
      </dl>

      {run?.phase === 'done' ? (
        <div
          className={`rounded-xl p-4 ring-1 ${
            run.decision.status === 'ALLOW'
              ? 'bg-emerald-50 ring-emerald-200'
              : run.decision.status === 'DENY'
                ? 'bg-red-50 ring-red-200'
                : 'bg-amber-50 ring-amber-200'
          }`}
        >
          <p className="flex items-center gap-1.5 text-[13px] font-semibold">
            {(() => {
              const S = STATUS[run.decision.status]
              return (
                <>
                  <S.icon size={15} /> {S.label} · {run.decision.blast_radius.toLowerCase()} risk
                </>
              )
            })()}
          </p>
          <p className="mt-1 text-[12.5px] text-slate-700">{run.decision.reason}</p>

          {run.decision.status === 'CHALLENGE_REQUIRED' && api.passkeySupported && (
            <button
              type="button"
              onClick={() => void api.signPasskey(spec)}
              disabled={pk?.phase === 'signing' || (pk?.phase === 'done' && pk.verified)}
              className="mt-3 flex w-full items-center justify-center gap-2 rounded-md bg-[#0b3a75] py-2.5 text-[13px] font-semibold text-white disabled:opacity-60"
            >
              {pk?.phase === 'signing' ? (
                <Loader2 size={15} className="animate-spin" />
              ) : pk?.phase === 'done' && pk.verified ? (
                <CheckCircle2 size={15} />
              ) : (
                <Fingerprint size={15} />
              )}
              {pk?.phase === 'done' && pk.verified ? 'Approved, passkey signature attached' : 'Approve as owner (passkey)'}
            </button>
          )}
          {pk?.phase === 'error' && <p className="mt-2 text-[11px] text-red-600">{pk.message}</p>}
        </div>
      ) : (
        <div className="flex items-center gap-2 rounded-xl bg-white p-4 text-[12.5px] text-slate-500 ring-1 ring-slate-200">
          <Loader2 size={14} className="animate-spin" /> Checking policy…
        </div>
      )}

      {run?.phase === 'done' && (
        <button
          type="button"
          onClick={onProof}
          className="flex items-center justify-between rounded-xl bg-white px-4 py-3 text-left ring-1 ring-slate-200 transition-colors hover:ring-[#0b3a75]/40"
        >
          <span>
            <span className="block text-[13px] font-semibold">Audit record</span>
            <span className="block font-mono text-[11px] text-slate-500">
              ECDSA P-256 · {run.latencyUs}µs{run.ledgerSeq ? ` · ledger #${run.ledgerSeq}` : ''}
            </span>
          </span>
          <span className="flex items-center gap-1 text-[12px] font-semibold text-[#0b3a75]">
            View <ArrowUpRight size={13} />
          </span>
        </button>
      )}

      <p className="mt-auto flex items-center gap-1 text-[11px] text-slate-400">
        <ChevronRight size={11} /> Limits are enforced before the tool runs, not reconciled after.
      </p>
    </aside>
  )
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex justify-between gap-3 px-3.5 py-2.5">
      <dt className="shrink-0 text-slate-500">{label}</dt>
      <dd className={`min-w-0 truncate text-right font-medium ${mono ? 'font-mono text-[11.5px]' : ''}`}>{value}</dd>
    </div>
  )
}
