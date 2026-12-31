// SPDX-License-Identifier: Apache-2.0
import { Suspense, useEffect, useRef, useState } from 'react'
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
import { AwayBand } from './components/AwayBand'
import { Hero, Stats, Story } from './components/Hero'
import { ReceiptsBand } from './components/ReceiptsBand'
import { BlockedCommand, ComparisonBand, ResultsBand } from './components/ResultsBand'
import {
  ACTION_GROUPS,
  CONSUMER_TABS,
  CORE_PROTOCOL_SCENARIOS,
  INSTITUTIONAL_TABS,
  type Lens,
  type ScenarioTab,
} from './lib/airlock'
import { truncateMiddle } from './lib/airlockUi'
import { AGENTS } from './lib/agents'
import { lazyPage } from './lib/lazyPage'
import { PageError } from './components/PageError'
import type { DocTopic } from './components/DocsPanel'

type View = 'agents' | 'receipts' | 'use-cases' | 'guide' | 'docs' | 'experiences' | 'connect' | 'lab' | 'proof'

// VITE_PUBLIC_DEMO=true (set only by `npm run build:public`, which
// builds the deployed site) omits every raw, copy-paste-ready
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
  : lazyPage(() => import('./components/DropInArtifactsPanel').then((m) => ({ default: m.DropInArtifactsPanel })))

// Every workspace loads on demand.
const ConnectMcpPanel = lazyPage(() => import('./components/ConnectMcpPanel').then((m) => ({ default: m.ConnectMcpPanel })))
const AgentsPanel = lazyPage(() => import('./components/AgentsPanel').then((m) => ({ default: m.AgentsPanel })))
const ReceiptsPanel = lazyPage(() => import('./components/ReceiptsPanel').then((m) => ({ default: m.ReceiptsPanel })))
const UseCasesPanel = lazyPage(() => import('./components/UseCasesPanel').then((m) => ({ default: m.UseCasesPanel })))
const GuidePanel = lazyPage(() => import('./components/GuidePanel').then((m) => ({ default: m.GuidePanel })))
const DocsPanel = lazyPage(() => import('./components/DocsPanel').then((m) => ({ default: m.DocsPanel })))
const ConsumerExperience = lazyPage(() =>
  import('./components/experience/ConsumerExperience').then((m) => ({ default: m.ConsumerExperience })),
)
const DeveloperExperience = lazyPage(() =>
  import('./components/experience/DeveloperExperience').then((m) => ({ default: m.DeveloperExperience })),
)
const BusinessExperience = lazyPage(() =>
  import('./components/experience/BusinessExperience').then((m) => ({ default: m.BusinessExperience })),
)
const InstitutionExperience = lazyPage(() =>
  import('./components/experience/InstitutionExperience').then((m) => ({ default: m.InstitutionExperience })),
)

const VIEWS: { id: View; label: string }[] = [
  { id: 'agents', label: 'Connect' },
  { id: 'receipts', label: 'AirReceipts' },
  { id: 'use-cases', label: 'Use cases' },
  { id: 'guide', label: 'Guide' },
  { id: 'docs', label: 'Docs' },
  { id: 'experiences', label: 'Demo' },
  { id: 'connect', label: 'Check MCP tools' },
  { id: 'lab', label: 'Policy Lab' },
  { id: 'proof', label: 'Proof' },
]

/** The security console also exposes the five foundational MCP protocol rules. */
const INSTITUTION_CONSOLE_TABS: ScenarioTab[] = [
  { id: 'core-protocol', label: 'Core MCP Protocol', scenarios: CORE_PROTOCOL_SCENARIOS },
  ...INSTITUTIONAL_TABS,
]

const ACTION_COUNT = new Set(ACTION_GROUPS.flatMap((g) => g.actions.map((a) => a.action))).size

/**
 * Three audiences over one engine. Every lens drives the same policy.wasm,
 * the same signing key and the same ledger; only the framing changes.
 */
const LENSES: { id: Lens; kicker: string; title: string; body: string; card: string; chip: string }[] = [
  {
    id: 'institutional',
    kicker: 'For your organization',
    title: 'Security & IT teams',
    body: 'An admin console for SSO, managed devices and audit: govern the MCP registry, pin one policy, roll out with Intune or Jamf, stream signed decisions to your SIEM.',
    card: 'bg-butter text-bark',
    chip: 'bg-bark text-white',
  },
  {
    id: 'developer',
    kicker: 'For your coding agent',
    title: 'Developers',
    body: 'See what changes once an agent has read a web page, and approve one risky command with a YubiKey or passkey.',
    card: 'bg-mint text-forest',
    chip: 'bg-forest text-white',
  },
  {
    id: 'smb',
    kicker: 'For your business',
    title: 'Small business',
    body: 'Payouts, refunds, outreach and books. A person approves what goes over the limit.',
    card: 'bg-haze text-navy',
    chip: 'bg-navy text-white',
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
  const [lens, setLens] = useState<Lens>(() => pick<Lens>([...LENSES.map((l) => l.id), 'consumer'], 'lens', 'institutional'))
  const [agentId, setAgentId] = useState(() => pick(AGENTS.map((a) => a.id), 'tool', AGENTS[0].id))
  const [crossOriginIsolated] = useState(() => window.crossOriginIsolated)
  const workspaceRef = useRef<HTMLDivElement | null>(null)
  // The console signs a receipt for every rule it shows, so the demo starts when someone gets near it, not on every visit.
  const [near, setNear] = useState(false)
  // The demo loads only now, so it goes to the phone setup by itself once it is there.
  const [toPhone, setToPhone] = useState(false)
  useEffect(() => {
    if (near || view !== 'experiences' || !workspaceRef.current) return
    const seen = new IntersectionObserver((entries) => entries.some((e) => e.isIntersecting) && setNear(true), { rootMargin: '300px' })
    seen.observe(workspaceRef.current)
    return () => seen.disconnect()
  }, [near, view])

  function choose(next: Lens) {
    setLens(next)
    remember({ lens: next })
  }

  function go(next: View, tool?: string) {
    setView(next)
    if (tool) setAgentId(tool)
    remember({ view: next, tool: tool ?? null, topic: null })
    // The demo sits under the home page's introduction; every other view is a page of its own.
    // A chosen tool brings its own steps into view.
    if (!tool) requestAnimationFrame(() => (next === 'experiences' ? workspaceRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }) : window.scrollTo(0, 0)))
  }

  function openResults() {
    // The docs page reads its section from the address when it opens.
    remember({ view: 'docs', tool: null, topic: 'results' })
    setView('docs')
  }

  function home() {
    setView('experiences')
    remember({ view: null, tool: null, topic: null, lens: null })
    requestAnimationFrame(() => window.scrollTo(0, 0))
  }

  return (
    <div className="relative min-h-screen overflow-x-clip bg-canvas text-zinc-100">
      {/* Nav */}
      <header className="sticky top-0 z-40 border-b border-white/5 bg-canvas">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-8">
          <button type="button" aria-label="AirLock, home" onClick={home} className="flex items-center gap-2.5">
            <Logo />
            <span className="font-display text-[19px] font-medium tracking-tight text-white">
              AirLock
            </span>
            <span className="hidden rounded-[10px] border border-white/10 px-2 py-0.5 font-mono text-[11px] text-zinc-400 sm:inline">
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
                className={`shrink-0 rounded-[10px] px-3.5 py-1.5 text-[13px] font-medium transition-colors ${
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
            <span className="shrink-0 font-mono text-[11px] text-zinc-600 ">Live</span>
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
        {view === 'experiences' && (
          <>
            <Hero
              onConnect={(tool) => go('agents', tool)}
              onExplore={() => {
                choose('developer')
                go('experiences')
              }}
            />
            <AwayBand
              onPhone={() => {
                choose('developer')
                setNear(true)
                setToPhone(true)
              }}
            />
            <ReceiptsBand onOpen={() => go('receipts')} />
            <ComparisonBand />
            <ResultsBand onOpen={openResults} />
            <BlockedCommand />
            <Stats status={status} actionCount={ACTION_COUNT} sealed={ledger.seq} />
            <Story />
          </>
        )}

        <div ref={workspaceRef} className={`flex scroll-mt-28 flex-col gap-8 ${view === 'experiences' ? '' : 'pt-12 sm:pt-16'}`}>
          <PageError key={`${view}:${lens}`}>
          <Suspense fallback={<div className="glass h-96 animate-pulse rounded-3xl" />}>
          {view === 'experiences' && (
            <>
              <div className="flex flex-col gap-2">
                <p className="text-[15px] font-medium text-teal-300 ">Pick your airlock</p>
                <h2 className="font-display text-4xl leading-none font-medium tracking-[-0.035em] text-white sm:text-6xl">
                  One engine. <em className="signature">Three ways in.</em>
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
                      onClick={() => choose(l.id)}
                      className={`relative flex flex-col gap-2 overflow-hidden rounded-3xl p-5 text-left transition-all ${l.card} ${
                        active ? 'outline-2 outline-offset-4 outline-white' : 'hover:brightness-95'
                      }`}
                    >
                      <span className={`w-fit rounded-[10px] px-2.5 py-0.5 text-[12px] font-medium ${l.chip}`}>
                        {l.kicker}
                      </span>
                      <span className="text-[28px] leading-tight font-medium tracking-[-0.03em]">{l.title}</span>
                      <span className="text-[15px] leading-snug">{l.body}</span>
                    </button>
                  )
                })}
              </div>
              <p className="-mt-4 text-[12px] text-zinc-500">
                Same <code className="text-zinc-400">policy.wasm</code>, same signing key, same ledger behind every lens.
                The companies and apps are made up. The verdicts are not: each was just computed and signed in this tab.
              </p>
              <button type="button" aria-pressed={lens === 'consumer'} onClick={() => choose('consumer')} className="-mt-4 self-start text-[15px] text-zinc-300 underline underline-offset-4 hover:text-white">
                See it in everyday apps
              </button>

              {near && <div key={lens} className="animate-airlock-in">
                {lens === 'developer' && <DeveloperExperience api={api} onConnect={() => go('agents')} toPhone={toPhone} onPhone={() => setToPhone(false)} />}
                {lens === 'consumer' && <ConsumerExperience tabs={CONSUMER_TABS} api={api} defaultTabId="payments-billing" />}
                {lens === 'smb' && <BusinessExperience tabs={CONSUMER_TABS} api={api} defaultTabId="workspace-auctions-biz" />}
                {lens === 'institutional' && (
                  <InstitutionExperience tabs={INSTITUTION_CONSOLE_TABS} api={api} evaluate={evaluate} signingKey={signingKey} />
                )}
              </div>}
            </>
          )}

          {view === 'agents' && (
            <AgentsPanel
              agentId={agentId}
              onSelect={(id) => {
                setAgentId(id)
                remember({ view: 'agents', tool: id })
              }}
            />
          )}

          {view === 'receipts' && <ReceiptsPanel onConnect={() => go('agents')} />}

          {view === 'use-cases' && <UseCasesPanel onGo={(next) => go(next)} />}

          {view === 'guide' && <GuidePanel onConnect={() => go('agents')} onReceipts={() => go('receipts')} onDocs={() => go('docs')} />}

          {view === 'docs' && (
            <DocsPanel
              topic={new URLSearchParams(window.location.search).get('topic') as DocTopic | null}
              onTopic={(topic) => remember({ view: 'docs', topic })}
              onGuide={() => go('guide')}
              onConnect={() => go('agents')}
              onReceipts={() => go('receipts')}
            />
          )}

          {view === 'connect' && <ConnectMcpPanel status={status} evaluate={evaluate} signingKey={signingKey} />}

          {view === 'lab' && (
            <div className="flex flex-col gap-6">
              <div className="max-w-3xl">
                <p className="text-[15px] font-medium text-teal-300 ">Policy Lab</p>
                <h2 className="font-display mt-2 text-4xl leading-none font-medium tracking-[-0.035em] text-white sm:text-6xl">
                  Pressure-test the policy <em className="signature">yourself.</em>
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
                <p className="text-[15px] font-medium text-teal-300 ">Proof</p>
                <h2 className="font-display mt-2 text-4xl leading-none font-medium tracking-[-0.035em] text-white sm:text-6xl">
                  Don&rsquo;t trust this page. <em className="signature">Verify it.</em>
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
                    className="flex shrink-0 items-center gap-1.5 rounded-[10px] border border-zinc-700 px-3 py-1.5 font-mono text-xs text-zinc-300 transition-colors hover:border-zinc-500 disabled:cursor-not-allowed disabled:opacity-40"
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
          </PageError>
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
              ? '© 2026 Victory Drive Ventures LLC · AirLock Technical Preview · Patent pending · Open Specification & Reference SDK licensed under Apache-2.0.'
              : 'Local developer build · Apache-2.0'}
          </span>
          <span className="flex gap-4">
            <a href="https://github.com/victory-drive-ventures/airlock-protocol" className="underline underline-offset-4 hover:text-white">Source</a>
            <a href="https://github.com/victory-drive-ventures/airlock-protocol/security/policy" className="underline underline-offset-4 hover:text-white">Report a security problem</a>
          </span>
        </div>
      </footer>
    </div>
  )
}

/** Keeps the address in step with the page, so a copied link opens the same tool. */
function remember(params: Record<string, string | null>) {
  const url = new URL(window.location.href)
  for (const [k, v] of Object.entries(params)) {
    if (v === null) url.searchParams.delete(k)
    else url.searchParams.set(k, v)
  }
  window.history.replaceState(null, '', url)
}

function pick<T extends string>(allowed: T[], key: string, fallback: T): T {
  const v = new URLSearchParams(window.location.search).get(key)
  return allowed.includes(v as T) ? (v as T) : fallback
}

function Logo({ small }: { small?: boolean }) {
  const s = small ? 18 : 28
  return (
    <svg width={s} height={s} viewBox="0 0 32 32" aria-hidden>
      <circle cx="16" cy="16" r="14" fill="none" stroke="#fbfbf6" strokeWidth="2.5" />
      <rect x="11" y="7" width="3" height="18" rx="1.5" fill="#ff8a75" />
      <rect x="18" y="7" width="3" height="18" rx="1.5" fill="#21fbac" />
    </svg>
  )
}

const PILL = 'flex shrink-0 items-center gap-1.5 rounded-[10px] border px-2.5 py-1 font-mono text-[12px]'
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
