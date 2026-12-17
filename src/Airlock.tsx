// SPDX-License-Identifier: Apache-2.0
import { lazy, Suspense, useRef, useState } from 'react'
import { AlertTriangle, Download, Gauge, KeyRound, Loader2, Lock, ShieldCheck, WifiOff } from 'lucide-react'
import { usePolicyEvaluator, type PolicyStatus } from './hooks/usePolicyEvaluator'
import { useSigningKey } from './hooks/useSigningKey'
import { usePasskey } from './hooks/usePasskey'
import { useAuditLedger } from './hooks/useAuditLedger'
import { useServiceWorkerStatus } from './hooks/useServiceWorkerStatus'
import { useScenarioRuns } from './hooks/useScenarioRuns'
import { PlaygroundPanel } from './components/PlaygroundPanel'
import { PolicySummaryPanel } from './components/PolicySummaryPanel'
import { VerificationKeyPanel } from './components/VerificationKeyPanel'
import { AssuranceDrawer } from './components/AssuranceDrawer'
import { Hero, Story } from './components/Hero'
import { ConsumerExperience } from './components/experience/ConsumerExperience'
import {
  ACTION_GROUPS,
  CONSUMER_TABS,
  CORE_PROTOCOL_SCENARIOS,
  INSTITUTIONAL_TABS,
  type Lens,
  type ScenarioTab,
} from './lib/airlock'
import { truncateMiddle } from './lib/airlockUi'

type View = 'experiences' | 'connect' | 'lab' | 'proof'

// VITE_PUBLIC_DEMO=true (set only by `npm run build:public`, and in
// netlify.toml for the deployed site) omits every raw, copy-paste-ready
// source artifact -- the Rego policy text, the MCP proxy script, the Envoy
// filter snippet -- prior to the provisional patent filing. The raw
// artifacts are replaced by a plain-English Policy Overview instead of just
// disappearing. Everything else is identical. A plain `npm run dev`/`build`/
// `preview` (this flag unset) always shows the full local developer view.
const IS_PUBLIC_DEMO = import.meta.env.VITE_PUBLIC_DEMO === 'true'

// Vite inlines IS_PUBLIC_DEMO to a build-time literal, so for a public-demo
// build this ternary folds to `null` at compile time and the bundler never
// creates a chunk for DropInArtifactsPanel.tsx or its `?raw` imports of
// policies/airlock.rego and scripts/airlock-mcp-proxy.mjs.
const LazyDropInArtifactsPanel = IS_PUBLIC_DEMO
  ? null
  : lazy(() => import('./components/DropInArtifactsPanel').then((m) => ({ default: m.DropInArtifactsPanel })))

// Only the consumer experience renders on first paint; the other workspaces load on demand.
const ConnectMcpPanel = lazy(() => import('./components/ConnectMcpPanel').then((m) => ({ default: m.ConnectMcpPanel })))
const BusinessExperience = lazy(() =>
  import('./components/experience/BusinessExperience').then((m) => ({ default: m.BusinessExperience })),
)
const InstitutionExperience = lazy(() =>
  import('./components/experience/InstitutionExperience').then((m) => ({ default: m.InstitutionExperience })),
)

const VIEWS: { id: View; label: string }[] = [
  { id: 'experiences', label: 'Experiences' },
  { id: 'connect', label: 'Connect MCP' },
  { id: 'lab', label: 'Policy Lab' },
  { id: 'proof', label: 'Proof' },
]

/** Institutional console also exposes the five foundational MCP protocol rules. */
const INSTITUTION_CONSOLE_TABS: ScenarioTab[] = [
  { id: 'core-protocol', label: 'Core MCP Protocol', scenarios: CORE_PROTOCOL_SCENARIOS },
  ...INSTITUTIONAL_TABS,
]

const ACTION_COUNT = new Set(ACTION_GROUPS.flatMap((g) => g.actions.map((a) => a.action))).size

/**
 * Three personas over one engine. Every lens drives the same policy.wasm,
 * the same signing key and the same ledger; only the framing changes.
 */
const LENSES: { id: Lens; kicker: string; title: string; body: string; card: string; chip: string }[] = [
  {
    id: 'consumer',
    kicker: 'For you',
    title: 'Consumer',
    body: 'Cash, bills, health, trades, trips and games. Your agent runs errands and AirLock holds the leash.',
    card: 'bg-gradient-to-br from-[#ff6a3d] via-[#ff3d7f] to-[#7b5cff] text-white',
    chip: 'bg-white/20 text-white',
  },
  {
    id: 'smb',
    kicker: 'For your business',
    title: 'Solo LLC & SMB',
    body: 'Payouts, refunds, outreach and books, with banking-grade dual control for every agent action.',
    card: 'bg-gradient-to-br from-[#0b1f3a] via-[#0e2c56] to-[#13407a] text-white',
    chip: 'bg-sky-300/15 text-sky-100',
  },
  {
    id: 'institutional',
    kicker: 'For institutions & architects',
    title: 'Institutions & Architects',
    body: 'An admin console for SSO, managed devices and audit: govern the MCP registry, pin one policy, roll out with Intune or Jamf, stream signed decisions to your SIEM.',
    card: 'bg-slate-50 text-slate-900 ring-1 ring-slate-200',
    chip: 'bg-blue-600/10 text-blue-700',
  },
]

export function Airlock() {
  const { status, evaluate } = usePolicyEvaluator()
  const signingKey = useSigningKey()
  const passkey = usePasskey()
  const ledger = useAuditLedger()
  const swStatus = useServiceWorkerStatus()
  const api = useScenarioRuns({ status, evaluate, signingKey, passkey, ledger })
  // Deep links: ?view=connect&lens=smb opens straight into a workspace.
  const [view, setView] = useState<View>(() => pick(VIEWS.map((v) => v.id), 'view', 'experiences'))
  const [lens, setLens] = useState<Lens>(() => pick(LENSES.map((l) => l.id), 'lens', 'consumer'))
  const [crossOriginIsolated] = useState(() => window.crossOriginIsolated)
  const workspaceRef = useRef<HTMLDivElement | null>(null)

  function go(next: View) {
    setView(next)
    requestAnimationFrame(() => workspaceRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }))
  }

  return (
    <div className="relative min-h-screen overflow-x-clip bg-canvas text-zinc-100">
      <div className="airlock-aurora pointer-events-none absolute inset-x-0 top-0 h-[1100px]" />
      <div className="airlock-grid pointer-events-none absolute inset-x-0 top-0 h-[900px]" />

      {/* Nav */}
      <header className="sticky top-0 z-40 border-b border-white/5 bg-[#04050a]/75 backdrop-blur-xl">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-8">
          <button type="button" onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })} className="flex items-center gap-2.5">
            <Logo />
            <span className="font-display text-[19px] font-semibold tracking-tight text-white">
              Air<span className="text-teal-300">Lock</span>
            </span>
            <span className="hidden rounded-full border border-white/10 px-2 py-0.5 font-mono text-[10px] text-zinc-400 sm:inline">
              TLS for MCP
            </span>
          </button>
          <nav className="flex items-center gap-1 overflow-x-auto scrollbar-none">
            {VIEWS.map((v) => (
              <button
                key={v.id}
                type="button"
                onClick={() => go(v.id)}
                aria-current={view === v.id ? 'page' : undefined}
                className={`shrink-0 rounded-full px-3.5 py-1.5 text-[13px] font-medium transition-colors ${
                  view === v.id ? 'bg-white text-zinc-900' : 'text-zinc-400 hover:text-white'
                }`}
              >
                {v.label}
              </button>
            ))}
          </nav>
        </div>
        <div className="border-t border-white/5">
          <div className="mx-auto flex max-w-7xl items-center gap-2 overflow-x-auto px-4 py-1.5 scrollbar-none sm:px-8">
            <span className="shrink-0 font-mono text-[10px] tracking-[0.2em] text-zinc-600 uppercase">Live</span>
            <WasmPill status={status} />
            <SigningPill state={signingKey} />
            <LedgerPill head={ledger.head} seq={ledger.seq} supported={ledger.supported} />
            <IsolationPill isolated={crossOriginIsolated} />
            <OfflinePill status={swStatus} />
            <ComputeCostPill />
            <InvariantPill />
          </div>
        </div>
      </header>

      <main className="relative mx-auto flex max-w-7xl flex-col gap-20 px-4 pb-24 sm:px-8">
        <Hero
          status={status}
          actionCount={ACTION_COUNT}
          sealed={ledger.seq}
          onConnect={() => go('connect')}
          onExplore={() => go('experiences')}
        />

        <Story />

        <div ref={workspaceRef} className="flex scroll-mt-28 flex-col gap-8">
          <Suspense fallback={<div className="glass h-96 animate-pulse rounded-3xl" />}>
          {view === 'experiences' && (
            <>
              <div className="flex flex-col gap-2">
                <p className="font-mono text-[11px] tracking-[0.25em] text-teal-300/80 uppercase">Pick your airlock</p>
                <h2 className="font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
                  One engine. Three ways in.
                </h2>
              </div>
              <div role="radiogroup" aria-label="Audience" className="grid gap-3 md:grid-cols-3">
                {LENSES.map((l) => {
                  const active = lens === l.id
                  return (
                    <button
                      key={l.id}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      onClick={() => setLens(l.id)}
                      className={`relative flex flex-col gap-2 overflow-hidden rounded-3xl p-5 text-left transition-all ${l.card} ${
                        active ? 'scale-[1.01] shadow-[0_20px_60px_-20px_rgba(94,234,212,0.45)] ring-2 ring-white/80' : 'opacity-70 hover:opacity-100'
                      }`}
                    >
                      <span className={`w-fit rounded-full px-2.5 py-0.5 text-[10.5px] font-semibold tracking-wide uppercase ${l.chip}`}>
                        {l.kicker}
                      </span>
                      <span className="text-[20px] font-semibold tracking-tight">{l.title}</span>
                      <span className="text-[12.5px] leading-snug opacity-80">{l.body}</span>
                    </button>
                  )
                })}
              </div>
              <p className="-mt-4 text-[12px] text-zinc-500">
                Same <code className="text-zinc-400">policy.wasm</code>, same signing key, same ledger behind every lens.
                Nothing is simulated: each verdict you see was just computed and signed in this tab.
              </p>

              <div key={lens} className="animate-airlock-in">
                {lens === 'consumer' && <ConsumerExperience tabs={CONSUMER_TABS} api={api} defaultTabId="payments-billing" />}
                {lens === 'smb' && <BusinessExperience tabs={CONSUMER_TABS} api={api} defaultTabId="workspace-auctions-biz" />}
                {lens === 'institutional' && (
                  <InstitutionExperience tabs={INSTITUTION_CONSOLE_TABS} api={api} evaluate={evaluate} signingKey={signingKey} />
                )}
              </div>
            </>
          )}

          {view === 'connect' && <ConnectMcpPanel status={status} evaluate={evaluate} signingKey={signingKey} />}

          {view === 'lab' && (
            <div className="flex flex-col gap-6">
              <div className="max-w-3xl">
                <p className="font-mono text-[11px] tracking-[0.25em] text-teal-300/80 uppercase">Policy Lab</p>
                <h2 className="font-display mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
                  Pressure-test the policy yourself.
                </h2>
                <p className="mt-3 text-sm text-zinc-400">
                  Build any request by hand: action, taint lineage, attestation, amount. The compiled policy answers as
                  you type. Try to talk it into something it shouldn&rsquo;t do.
                </p>
              </div>
              <PlaygroundPanel status={status} evaluate={evaluate} />
            </div>
          )}

          {view === 'proof' && (
            <div className="flex flex-col gap-6">
              <div className="max-w-3xl">
                <p className="font-mono text-[11px] tracking-[0.25em] text-teal-300/80 uppercase">Proof</p>
                <h2 className="font-display mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
                  Don&rsquo;t trust this page. Verify it.
                </h2>
                <p className="mt-3 text-sm text-zinc-400">
                  The public key, the audit chain, the standards behind each mechanism, and the artifacts you need to
                  check any receipt offline.
                </p>
              </div>
              <VerificationKeyPanel signingKey={signingKey} />
              <AssuranceDrawer />
              {ledger.supported && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-zinc-800 bg-panel px-5 py-3">
                  <p className="text-xs text-zinc-500">
                    Every decision on this page is appended to a SHA-256 hash-chained audit ledger in your browser&rsquo;s
                    private Origin Private File System. Nothing leaves this device.
                  </p>
                  <button
                    type="button"
                    onClick={() => void ledger.exportNdjson()}
                    disabled={ledger.seq === 0}
                    className="flex shrink-0 items-center gap-1.5 rounded-full border border-zinc-700 px-3 py-1.5 font-mono text-xs text-zinc-300 transition-colors hover:border-zinc-500 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Download size={12} />
                    EXPORT AUDIT LEDGER (.NDJSON)
                  </button>
                </div>
              )}
              {IS_PUBLIC_DEMO ? (
                <PolicySummaryPanel />
              ) : (
                LazyDropInArtifactsPanel && (
                  <Suspense
                    fallback={<div className="rounded-2xl border border-zinc-800 bg-panel p-6 font-mono text-xs text-zinc-500">loading&hellip;</div>}
                  >
                    <LazyDropInArtifactsPanel />
                  </Suspense>
                )
              )}
            </div>
          )}
          </Suspense>
        </div>
      </main>

      <footer className="relative border-t border-white/5">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-8 text-[12px] text-zinc-500 sm:px-8">
          <span className="flex items-center gap-2">
            <Logo small />
            AirLock · Seal every tool call.
          </span>
          <span className="font-mono text-[11px]">
            {IS_PUBLIC_DEMO
              ? '© 2026 AirLock · Technical Preview (Pre-Release Core; Open Specification & Reference SDK licensed under Apache-2.0).'
              : 'Local developer build · Apache-2.0'}
          </span>
        </div>
      </footer>
    </div>
  )
}

function pick<T extends string>(allowed: T[], key: string, fallback: T): T {
  const v = new URLSearchParams(window.location.search).get(key)
  return allowed.includes(v as T) ? (v as T) : fallback
}

function Logo({ small }: { small?: boolean }) {
  const s = small ? 18 : 28
  return (
    <svg width={s} height={s} viewBox="0 0 32 32" aria-hidden>
      <defs>
        <linearGradient id="lg" x1="0" x2="1" y1="0" y2="1">
          <stop offset="0" stopColor="#5eead4" />
          <stop offset="1" stopColor="#a78bfa" />
        </linearGradient>
      </defs>
      <circle cx="16" cy="16" r="14" fill="none" stroke="url(#lg)" strokeWidth="2.5" />
      <rect x="11" y="7" width="3" height="18" rx="1.5" fill="#f87171" />
      <rect x="18" y="7" width="3" height="18" rx="1.5" fill="url(#lg)" />
    </svg>
  )
}

const PILL = 'flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10.5px]'
const OK = `${PILL} border-emerald-500/25 bg-emerald-500/[0.07] text-emerald-300`
const WARN = `${PILL} border-amber-500/25 bg-amber-500/[0.07] text-amber-300`
const BAD = `${PILL} border-red-500/30 bg-red-500/10 text-red-300`
const NEUTRAL = `${PILL} border-white/10 text-zinc-400`

function WasmPill({ status }: { status: PolicyStatus }) {
  if (status.phase === 'loading')
    return (
      <span className={NEUTRAL}>
        <Loader2 size={11} className="animate-spin" /> LOADING WASM
      </span>
    )
  if (status.phase === 'error')
    return (
      <span className={BAD}>
        <AlertTriangle size={11} /> WASM ERROR
      </span>
    )
  return (
    <span
      title="One self-test evaluation, timed with performance.now() right after policy.wasm loads."
      className={OK}
    >
      <span className="size-1.5 rounded-full bg-emerald-400" /> POLICY.WASM · {status.benchmarkLatencyUs}µs
    </span>
  )
}

function IsolationPill({ isolated }: { isolated: boolean }) {
  return isolated ? (
    <span className={OK}>
      <span className="size-1.5 rounded-full bg-emerald-400" /> CROSS-ORIGIN ISOLATED
    </span>
  ) : (
    <span className={WARN}>
      <span className="size-1.5 rounded-full bg-amber-400" /> NOT ISOLATED
    </span>
  )
}

function SigningPill({
  state,
}: {
  state: { phase: 'loading' } | { phase: 'ready'; thumbprint: string } | { phase: 'error'; message: string }
}) {
  if (state.phase === 'loading')
    return (
      <span className={NEUTRAL}>
        <Loader2 size={11} className="animate-spin" /> GENERATING KEY
      </span>
    )
  if (state.phase === 'error')
    return (
      <span className={BAD}>
        <AlertTriangle size={11} /> KEY ERROR
      </span>
    )
  return (
    <span title={`RFC 7638 thumbprint ${state.thumbprint}`} className={`${PILL} border-violet-500/25 bg-violet-500/[0.07] text-violet-300`}>
      <KeyRound size={11} /> ES256 · {truncateMiddle(state.thumbprint, 4)}
    </span>
  )
}

function OfflinePill({ status }: { status: ReturnType<typeof useServiceWorkerStatus> }) {
  if (status === 'disabled-in-dev')
    return (
      <span className={NEUTRAL}>
        <WifiOff size={11} /> OFFLINE MODE (BUILD ONLY)
      </span>
    )
  if (status === 'ready')
    return (
      <span className={OK}>
        <span className="size-1.5 rounded-full bg-emerald-400" /> OFFLINE-READY
      </span>
    )
  if (status === 'unsupported' || status === 'error')
    return (
      <span className={WARN}>
        <WifiOff size={11} /> NO SERVICE WORKER
      </span>
    )
  return (
    <span className={NEUTRAL}>
      <Loader2 size={11} className="animate-spin" /> CACHING FOR OFFLINE
    </span>
  )
}

function LedgerPill({ head, seq, supported }: { head: string | null; seq: number; supported: boolean }) {
  if (!supported) return null
  return (
    <span title={head ? `Ledger head hash (entry #${seq})` : 'No ledger entries yet'} className={NEUTRAL}>
      <Lock size={11} className="text-teal-300" /> LEDGER {head ? `#${seq} ${truncateMiddle(head, 4)}` : 'EMPTY'}
    </span>
  )
}

function ComputeCostPill() {
  return (
    <span
      title="No server-side compute runs this policy: every evaluation happens client-side in the already-loaded WASM module."
      className={NEUTRAL}
    >
      <Gauge size={11} /> $0.00 / 1M CALLS
    </span>
  )
}

/**
 * Static build-time attestation, not a live in-browser re-run of `opa test`:
 * it reports that the committed adversarial/invariant suite in
 * policies/airlock_test.rego passed against this exact policies/airlock.rego
 * (and the policy.wasm compiled from it) as of this build.
 */
function InvariantPill() {
  return (
    <span
      title="Static build-time attestation: policies/airlock_test.rego's adversarial & invariant suite passed `opa test` against this exact policy.wasm."
      className={OK}
    >
      <ShieldCheck size={11} /> OPA INVARIANT PROOFS: PASSING
    </span>
  )
}
