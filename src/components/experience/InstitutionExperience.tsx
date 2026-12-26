// SPDX-License-Identifier: Apache-2.0
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Activity,
  BadgeCheck,
  Ban,
  Building2,
  CheckCircle2,
  ChevronRight,
  ClipboardCheck,
  Download,
  FileSearch,
  Fingerprint,
  KeyRound,
  LayoutDashboard,
  Laptop,
  Lock,
  PlayCircle,
  RotateCcw,
  ScrollText,
  Server,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Users,
  X,
} from 'lucide-react'
import type { Decision, DecisionStatus, PolicyInput, ScenarioSpec, ScenarioTab } from '../../lib/airlock'
import type { SigningKeyState } from '../../hooks/useSigningKey'
import type { ScenarioRunsApi } from '../../hooks/useScenarioRuns'
import { truncateMiddle } from '../../lib/airlockUi'
import { CATALOG, type CatalogServer } from '../../lib/marketplace'
import { CONTEXTS, parseMcpInput, type ContainmentContext } from '../../lib/mcpImport'
import { MCP_DROP_IN, PLATFORMS, buildHookRollout, buildRollout, enterpriseToolMap, platformSpec, type Platform } from '../../lib/enterpriseDeploy'
import { policyWasmSha256 } from '../../lib/certificate'
import { exportLedgerNdjson } from '../../lib/ledger'
import { ProofModal } from './ProofModal'

/**
 * INSTITUTION & ARCHITECT lens: an enterprise admin console.
 *
 * Everything an endpoint, identity or security team needs to put agents on
 * corporate-managed devices: a governed MCP registry (approve / block /
 * upload), the policy that decides every tool call, a signed audit trail,
 * and an MDM-ready rollout pinned to one policy hash. Every verdict on screen
 * comes from the same policy.wasm the endpoints run.
 */

type Section = 'overview' | 'registry' | 'policies' | 'rollout' | 'audit' | 'identity'
type Role = 'admin' | 'approver' | 'auditor'
type Status = 'approved' | 'pending' | 'blocked'
type Classification = 'Restricted' | 'Confidential' | 'Internal'

interface RegistryEntry {
  server: CatalogServer
  status: Status
  owner: string
  classification: Classification
  source: 'catalog' | 'uploaded'
}

const ROLES: { id: Role; label: string; group: string; can: string[] }[] = [
  {
    id: 'admin',
    label: 'Security Admin',
    group: 'airlock-admins',
    can: ['Approve, block and upload MCP servers', 'Pin the policy and build the device rollout', 'Everything an Auditor can do'],
  },
  {
    id: 'approver',
    label: 'Approver',
    group: 'airlock-approvers',
    can: ['Approve step-up requests with a passkey', 'Review pending MCP servers', 'Read the audit trail'],
  },
  { id: 'auditor', label: 'Auditor', group: 'airlock-auditors', can: ['Read-only console', 'Export the signed audit trail'] },
]

const INITIAL: Record<string, Omit<RegistryEntry, 'server' | 'source'>> = {
  mail: { status: 'approved', owner: 'All employees', classification: 'Confidential' },
  files: { status: 'approved', owner: 'All employees', classification: 'Confidential' },
  chat: { status: 'approved', owner: 'All employees', classification: 'Internal' },
  browser: { status: 'approved', owner: 'All employees', classification: 'Internal' },
  payments: { status: 'approved', owner: 'Finance Ops', classification: 'Restricted' },
  crm: { status: 'pending', owner: 'Sales Ops', classification: 'Confidential' },
  code: { status: 'pending', owner: 'Engineering', classification: 'Restricted' },
  health: { status: 'pending', owner: 'Benefits', classification: 'Restricted' },
  shell: { status: 'blocked', owner: 'Engineering', classification: 'Restricted' },
  brokerage: { status: 'blocked', owner: 'Treasury', classification: 'Restricted' },
  shop: { status: 'blocked', owner: 'Procurement', classification: 'Internal' },
  travel: { status: 'blocked', owner: 'Travel desk', classification: 'Internal' },
}

const STATUS_CHIP: Record<Status, string> = {
  approved: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
  pending: 'bg-amber-50 text-amber-800 ring-amber-600/20',
  blocked: 'bg-slate-100 text-slate-600 ring-slate-500/20',
}
const STATUS_LABEL: Record<Status, string> = { approved: 'Approved', pending: 'Pending review', blocked: 'Blocked' }

const DEC_CHIP: Record<DecisionStatus, string> = {
  ALLOW: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
  CHALLENGE_REQUIRED: 'bg-amber-50 text-amber-800 ring-amber-600/20',
  DENY: 'bg-red-50 text-red-700 ring-red-600/20',
}
const DEC_LABEL: Record<DecisionStatus, string> = { ALLOW: 'Allowed', CHALLENGE_REQUIRED: 'Step-up', DENY: 'Denied' }
const RANK: Record<DecisionStatus, number> = { DENY: 0, CHALLENGE_REQUIRED: 1, ALLOW: 2 }

const NAV: { id: Section; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'registry', label: 'MCP registry', icon: Server },
  { id: 'policies', label: 'Policies', icon: ShieldCheck },
  { id: 'rollout', label: 'Devices & rollout', icon: Laptop },
  { id: 'audit', label: 'Audit & SIEM', icon: ScrollText },
  { id: 'identity', label: 'Identity & access', icon: Users },
]

type Evaluate = (input: PolicyInput) => Decision | null

/** Worst-case posture of one server's tools: a session that has read untrusted content, and an unknown amount. */
function serverPosture(server: CatalogServer, evaluate: Evaluate, ready: boolean) {
  const map = enterpriseToolMap(server)
  const tools = server.tools.map((t) => {
    const e = map[t.name]
    const input: PolicyInput = { action: e.action, taint_lineage: [...e.taint_lineage] }
    if (e.amount !== undefined) input.amount = e.amount
    else if (e.amount_arg) input.amount = Number.MAX_SAFE_INTEGER
    if (e.limit !== undefined) input.limit = e.limit
    return { name: t.name, description: t.description, action: e.action, decision: ready ? evaluate(input) : null }
  })
  const count = (s: DecisionStatus) => tools.filter((t) => t.decision?.status === s).length
  return { tools, denied: count('DENY'), stepUp: count('CHALLENGE_REQUIRED'), allowed: count('ALLOW') }
}

export function InstitutionExperience({
  tabs,
  api,
  evaluate,
  signingKey,
}: {
  tabs: ScenarioTab[]
  api: ScenarioRunsApi
  evaluate: Evaluate
  signingKey: SigningKeyState
}) {
  const [section, setSection] = useState<Section>('overview')
  const [role, setRole] = useState<Role>('admin')
  const [registry, setRegistry] = useState<RegistryEntry[]>(() =>
    CATALOG.map((server) => ({ server, source: 'catalog' as const, ...(INITIAL[server.id] ?? { status: 'pending', owner: 'Unassigned', classification: 'Internal' }) })),
  )
  const [policyHash, setPolicyHash] = useState<string | null>(null)
  useEffect(() => {
    policyWasmSha256().then(setPolicyHash, () => setPolicyHash(null))
  }, [])

  // Keep every policy scenario evaluated so the overview and audit log are live.
  const { ready, runMany } = api
  const allSpecs = useMemo(() => tabs.flatMap((t) => t.scenarios), [tabs])
  useEffect(() => {
    if (ready) runMany(allSpecs)
  }, [ready, allSpecs, runMany])

  const postures = useMemo(
    () => new Map(registry.map((r) => [r.server.id, serverPosture(r.server, evaluate, api.ready)])),
    [registry, evaluate, api.ready],
  )

  const setStatus = (id: string, status: Status) => setRegistry((prev) => prev.map((r) => (r.server.id === id ? { ...r, status } : r)))
  const roleMeta = ROLES.find((r) => r.id === role)!

  return (
    <div className="overflow-hidden rounded-2xl bg-slate-50 font-sans text-[13px] text-slate-700 ring-1 ring-slate-900/10">
      {/* Top bar */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white px-5 py-3">
        <div className="flex items-center gap-3">
          <div className="grid h-8 w-8 place-items-center rounded-lg bg-slate-900 text-white">
            <Lock size={15} />
          </div>
          <div className="leading-tight">
            <p className="text-[14px] font-medium text-slate-900">AirLock Admin</p>
            <p className="text-[11.5px] text-slate-500">Your organization · self-hosted · production policy</p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="hidden items-center gap-1.5 rounded-md bg-slate-100 px-2 py-1 font-mono text-[11px] text-slate-600 md:flex">
            <Fingerprint size={12} /> policy {policyHash ? policyHash.slice(0, 12) : '…'}
          </span>
          <label className="flex items-center gap-2 rounded-md border border-slate-200 bg-white py-1 pr-1 pl-2.5 text-[12px] text-slate-600">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            SSO preview as
            <select
              value={role}
              onChange={(e) => setRole(e.target.value as Role)}
              className="rounded border-0 bg-slate-100 py-0.5 pr-6 pl-2 text-[12px] font-medium text-slate-900 focus:ring-2 focus:ring-teal-700"
            >
              {ROLES.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.label}
                </option>
              ))}
            </select>
          </label>
        </div>
      </header>

      <div className="grid md:grid-cols-[208px_1fr]">
        {/* Side nav */}
        <nav className="flex gap-1 overflow-x-auto border-b border-slate-200 bg-white p-2 scrollbar-none md:flex-col md:border-r md:border-b-0 md:p-3">
          {NAV.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => setSection(id)}
              className={`flex shrink-0 items-center gap-2.5 rounded-md px-3 py-2 text-left text-[13px] font-medium transition-colors ${
                section === id ? 'bg-teal-50 text-teal-700' : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              <Icon size={15} /> {label}
            </button>
          ))}
          <div className="mt-auto hidden rounded-lg bg-slate-50 p-3 text-[11.5px] leading-relaxed text-slate-500 ring-1 ring-slate-200 md:block">
            <p className="mb-1 font-medium text-slate-700">{roleMeta.label}</p>
            {roleMeta.can.map((c) => (
              <p key={c}>· {c}</p>
            ))}
          </div>
        </nav>

        <main className="min-w-0 p-4 md:p-6">
          {section === 'overview' && (
            <Overview registry={registry} postures={postures} api={api} specs={allSpecs} policyHash={policyHash} signingKey={signingKey} go={setSection} />
          )}
          {section === 'registry' && (
            <Registry registry={registry} postures={postures} role={role} setStatus={setStatus} onUpload={(e) => setRegistry((p) => [...e, ...p])} />
          )}
          {section === 'policies' && <Policies tabs={tabs} api={api} evaluate={evaluate} />}
          {section === 'rollout' && <Rollout registry={registry} role={role} policyHash={policyHash} />}
          {section === 'audit' && <Audit api={api} specs={allSpecs} signingKey={signingKey} />}
          {section === 'identity' && <Identity role={role} />}
        </main>
      </div>
    </div>
  )
}

/* ───────────────────────── shared bits ───────────────────────── */

function PageHead({ title, sub, action }: { title: string; sub: string; action?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h3 className="text-[18px] font-medium tracking-tight text-slate-900">{title}</h3>
        <p className="mt-0.5 max-w-2xl text-[13px] text-slate-500">{sub}</p>
      </div>
      {action}
    </div>
  )
}

function Card({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={`rounded-xl bg-white ring-1 ring-slate-200 ${className}`}>{children}</div>
}

function Chip({ cls, children }: { cls: string; children: ReactNode }) {
  return <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-[11.5px] font-medium ring-1 ring-inset ${cls}`}>{children}</span>
}

function Btn({
  children,
  onClick,
  disabled,
  primary,
  title,
}: {
  children: ReactNode
  onClick?: () => void
  disabled?: boolean
  primary?: boolean
  title?: string
}) {
  return (
    <button
      type="button"
      title={title}
      onClick={onClick}
      disabled={disabled}
      className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-[12.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
        primary ? 'bg-teal-700 text-white hover:bg-teal-700' : 'bg-white text-slate-700 ring-1 ring-slate-300 hover:bg-slate-50'
      }`}
    >
      {children}
    </button>
  )
}

const NOT_ALLOWED = 'Your role cannot do this'

function downloadText(name: string, text: string, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text.endsWith('\n') ? text : text + '\n'], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

/* ───────────────────────── overview ───────────────────────── */

function Overview({
  registry,
  postures,
  api,
  specs,
  policyHash,
  signingKey,
  go,
}: {
  registry: RegistryEntry[]
  postures: Map<string, ReturnType<typeof serverPosture>>
  api: ScenarioRunsApi
  specs: ScenarioSpec[]
  policyHash: string | null
  signingKey: SigningKeyState
  go: (s: Section) => void
}) {
  const approved = registry.filter((r) => r.status === 'approved')
  const pending = registry.filter((r) => r.status === 'pending')
  const governed = approved.reduce((n, r) => n + r.server.tools.length, 0)
  const unattended = approved.reduce((n, r) => n + (postures.get(r.server.id)?.allowed ?? 0), 0)
  const done = specs.map((s) => api.runs[s.id]).filter((r) => r?.phase === 'done')
  const denied = done.filter((r) => r.phase === 'done' && r.decision.status === 'DENY').length

  const kpis = [
    { label: 'Approved MCP servers', value: `${approved.length}`, sub: `${pending.length} awaiting review`, tone: 'text-slate-900' },
    { label: 'Tools under policy', value: `${governed}`, sub: 'Unknown tools are denied', tone: 'text-slate-900' },
    { label: 'Run without a human', value: `${unattended}`, sub: 'Worst case: tainted session', tone: 'text-slate-900' },
    { label: 'Decisions this session', value: `${done.length}`, sub: `${denied} denied · all signed`, tone: 'text-slate-900' },
  ]

  const steps: { title: string; body: string; done: boolean; go: Section }[] = [
    { title: 'Connect identity', body: 'Map IdP groups to Admin, Approver and Auditor.', done: false, go: 'identity' },
    { title: 'Approve MCP servers', body: `${approved.length} approved, ${pending.length} pending review.`, done: pending.length === 0, go: 'registry' },
    { title: 'Pin the policy', body: policyHash ? `SHA-256 ${policyHash.slice(0, 16)}…` : 'Hashing policy.wasm…', done: !!policyHash, go: 'policies' },
    { title: 'Roll out to managed devices', body: 'Intune, Jamf or your fleet tool. Posture-gated.', done: false, go: 'rollout' },
    { title: 'Stream the audit trail', body: 'OCSF-aligned NDJSON into your SIEM.', done: false, go: 'audit' },
  ]

  return (
    <>
      <PageHead
        title="Agent access posture"
        sub="Every tool call from a managed device is decided by one pinned policy before it runs, and every decision is signed."
      />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {kpis.map((k) => (
          <Card key={k.label} className="p-4">
            <p className="text-[12px] font-medium text-slate-500">{k.label}</p>
            <p className={`mt-1 text-[26px] font-medium tracking-tight tabular-nums ${k.tone}`}>{k.value}</p>
            <p className="text-[12px] text-slate-500">{k.sub}</p>
          </Card>
        ))}
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-[1.25fr_1fr]">
        <Card>
          <div className="border-b border-slate-200 px-4 py-3">
            <p className="font-medium text-slate-900">Rollout checklist</p>
          </div>
          <ol>
            {steps.map((s, i) => (
              <li key={s.title}>
                <button type="button" onClick={() => go(s.go)} className="flex w-full items-center gap-3 border-b border-slate-100 px-4 py-3 text-left last:border-0 hover:bg-slate-50">
                  {s.done ? (
                    <CheckCircle2 size={18} className="shrink-0 text-emerald-600" />
                  ) : (
                    <span className="grid h-[18px] w-[18px] shrink-0 place-items-center rounded-full ring-1 ring-slate-300 text-[11px] font-medium text-slate-500">{i + 1}</span>
                  )}
                  <span className="min-w-0 flex-1">
                    <span className="block font-medium text-slate-900">{s.title}</span>
                    <span className="block truncate text-[12px] text-slate-500">{s.body}</span>
                  </span>
                  <ChevronRight size={16} className="text-slate-500" />
                </button>
              </li>
            ))}
          </ol>
        </Card>

        <Card className="flex flex-col">
          <div className="border-b border-slate-200 px-4 py-3">
            <p className="font-medium text-slate-900">Trust anchors</p>
          </div>
          <dl className="grid flex-1 grid-cols-[120px_1fr] gap-x-3 gap-y-2.5 p-4 text-[12.5px]">
            <dt className="text-slate-500">Policy</dt>
            <dd className="font-mono break-all text-slate-800">{policyHash ? truncateMiddle(policyHash, 14) : '…'}</dd>
            <dt className="text-slate-500">Package</dt>
            <dd className="font-mono text-slate-800">airlock.authz · default deny</dd>
            <dt className="text-slate-500">Receipt key</dt>
            <dd className="font-mono text-slate-800">ES256 {signingKey.phase === 'ready' ? truncateMiddle(signingKey.thumbprint, 8) : '…'}</dd>
            <dt className="text-slate-500">Evaluation</dt>
            <dd className="text-slate-800">In-process WebAssembly on the endpoint. No decision leaves the device.</dd>
            <dt className="text-slate-500">Human approval</dt>
            <dd className="text-slate-800">WebAuthn passkey step-up</dd>
          </dl>
          <p className="border-t border-slate-100 px-4 py-3 text-[11.5px] text-slate-500">
            AirLock enforces what an agent may do. It relies on your IdP for who the user is and on your MDM and EDR for the device it runs on.
          </p>
        </Card>
      </div>
    </>
  )
}

/* ───────────────────────── registry ───────────────────────── */

const UPLOAD_CONTEXTS: { id: ContainmentContext; label: string }[] = [
  { id: 'workspace', label: 'Corporate knowledge (mail, docs, drive)' },
  { id: 'general', label: 'General internal tools' },
  { id: 'business', label: 'Business operations' },
  { id: 'payments', label: 'Payments & billing' },
  { id: 'engineering', label: 'Engineering' },
  { id: 'health', label: 'Health data (PHI)' },
]

function Registry({
  registry,
  postures,
  role,
  setStatus,
  onUpload,
}: {
  registry: RegistryEntry[]
  postures: Map<string, ReturnType<typeof serverPosture>>
  role: Role
  setStatus: (id: string, s: Status) => void
  onUpload: (e: RegistryEntry[]) => void
}) {
  const [filter, setFilter] = useState<'all' | Status>('all')
  const [open, setOpen] = useState<string | null>(null)
  const [uploading, setUploading] = useState(false)
  const isAdmin = role === 'admin'
  const rows = registry.filter((r) => filter === 'all' || r.status === filter)
  const count = (s: Status) => registry.filter((r) => r.status === s).length

  return (
    <>
      <PageHead
        title="MCP registry"
        sub="The only MCP servers managed devices can launch. Approved servers run behind the AirLock proxy; anything not approved here cannot start."
        action={
          <Btn primary disabled={!isAdmin} title={isAdmin ? undefined : NOT_ALLOWED} onClick={() => setUploading(true)}>
            <Upload size={14} /> Upload MCP server
          </Btn>
        }
      />

      {uploading && <UploadPanel existing={registry.map((r) => r.server.id)} onClose={() => setUploading(false)} onAdd={(e) => { onUpload(e); setUploading(false) }} />}

      <div className="mb-3 flex flex-wrap gap-1.5">
        {(['all', 'approved', 'pending', 'blocked'] as const).map((f) => (
          <button
            key={f}
            type="button"
            onClick={() => setFilter(f)}
            className={`rounded-md px-2.5 py-1 text-[12px] font-medium ${filter === f ? 'bg-slate-900 text-white' : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50'}`}
          >
            {f === 'all' ? `All ${registry.length}` : `${STATUS_LABEL[f]} ${count(f)}`}
          </button>
        ))}
      </div>

      <Card className="overflow-x-auto">
        <table className="w-full min-w-[820px] text-left">
          <thead className="border-b border-slate-200 bg-slate-50 text-[11.5px] font-medium text-slate-500">
            <tr>
              <th className="px-4 py-2.5 font-medium">Server</th>
              <th className="px-3 py-2.5 font-medium">Owner</th>
              <th className="px-3 py-2.5 font-medium">Data</th>
              <th className="px-3 py-2.5 font-medium">Worst-case tool posture</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-4 py-2.5 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const p = postures.get(r.server.id)
              const isOpen = open === r.server.id
              return (
                <RegistryRow
                  key={r.server.id}
                  r={r}
                  p={p}
                  isOpen={isOpen}
                  toggle={() => setOpen(isOpen ? null : r.server.id)}
                  isAdmin={isAdmin}
                  setStatus={setStatus}
                />
              )
            })}
          </tbody>
        </table>
      </Card>
      <p className="mt-2 text-[11.5px] text-slate-500">
        Posture is computed live against policy.wasm assuming the agent has read untrusted content and the amount is unknown.
        Catalogue entries are generic examples; upload your own server for an exact map.
      </p>
    </>
  )
}

function RegistryRow({
  r,
  p,
  isOpen,
  toggle,
  isAdmin,
  setStatus,
}: {
  r: RegistryEntry
  p: ReturnType<typeof serverPosture> | undefined
  isOpen: boolean
  toggle: () => void
  isAdmin: boolean
  setStatus: (id: string, s: Status) => void
}) {
  const total = r.server.tools.length || 1
  return (
    <>
      <tr className={`border-b border-slate-100 ${isOpen ? 'bg-slate-50' : 'hover:bg-slate-50/60'}`}>
        <td className="px-4 py-3">
          <button type="button" onClick={toggle} className="flex items-center gap-3 text-left">
            <ChevronRight size={14} className={`shrink-0 text-slate-500 transition-transform ${isOpen ? 'rotate-90' : ''}`} />
            <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-slate-100 text-[15px]">{r.server.glyph}</span>
            <span>
              <span className="flex items-center gap-1.5 font-medium text-slate-900">
                {r.server.name}
                {r.source === 'uploaded' && <Chip cls="bg-teal-50 text-teal-700 ring-teal-700/20">Uploaded</Chip>}
              </span>
              <span className="block whitespace-nowrap text-[12px] text-slate-500">
                {r.server.tools.length} tools · {CONTEXTS.find((c) => c.id === r.server.context)?.label}
              </span>
            </span>
          </button>
        </td>
        <td className="px-3 py-3 text-slate-600">{r.owner}</td>
        <td className="px-3 py-3">
          <span className={`text-[12px] font-medium ${r.classification === 'Restricted' ? 'text-red-700' : r.classification === 'Confidential' ? 'text-amber-800' : 'text-slate-600'}`}>
            {r.classification}
          </span>
        </td>
        <td className="px-3 py-3">
          {p ? (
            <div className="w-48">
              <div className="flex h-1.5 overflow-hidden rounded-full bg-slate-100">
                <span className="bg-red-500" style={{ width: `${(p.denied / total) * 100}%` }} />
                <span className="bg-amber-400" style={{ width: `${(p.stepUp / total) * 100}%` }} />
                <span className="bg-emerald-500" style={{ width: `${(p.allowed / total) * 100}%` }} />
              </div>
              <p className="mt-1 text-[11.5px] text-slate-500">
                {p.denied} denied · {p.stepUp} step-up · {p.allowed} allowed
              </p>
            </div>
          ) : null}
        </td>
        <td className="px-3 py-3">
          <Chip cls={STATUS_CHIP[r.status]}>{STATUS_LABEL[r.status]}</Chip>
        </td>
        <td className="px-4 py-3">
          <div className="flex justify-end gap-1.5">
            {r.status !== 'approved' && (
              <Btn disabled={!isAdmin || !r.server.command} title={!isAdmin ? NOT_ALLOWED : undefined} onClick={() => setStatus(r.server.id, 'approved')}>
                <BadgeCheck size={13} /> Approve
              </Btn>
            )}
            {r.status !== 'blocked' && (
              <Btn disabled={!isAdmin} title={!isAdmin ? NOT_ALLOWED : undefined} onClick={() => setStatus(r.server.id, 'blocked')}>
                <Ban size={13} /> Block
              </Btn>
            )}
          </div>
        </td>
      </tr>
      {isOpen && p && (
        <tr className="border-b border-slate-200 bg-slate-50">
          <td colSpan={6} className="px-4 pt-1 pb-4">
            <div className="overflow-hidden rounded-lg bg-white ring-1 ring-slate-200">
              <table className="w-full text-left text-[12.5px]">
                <thead className="bg-slate-50 text-[11px] text-slate-500">
                  <tr>
                    <th className="px-3 py-2 font-medium">Tool</th>
                    <th className="px-3 py-2 font-medium">Mapped capability</th>
                    <th className="px-3 py-2 font-medium">Decision</th>
                    <th className="px-3 py-2 font-medium">Why</th>
                  </tr>
                </thead>
                <tbody>
                  {p.tools.map((t) => (
                    <tr key={t.name} className="border-t border-slate-100 align-top">
                      <td className="px-3 py-2">
                        <span className="font-mono text-slate-900">{t.name}</span>
                        <span className="block text-[11.5px] text-slate-500">{t.description}</span>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11.5px] text-slate-600">{t.action}</td>
                      <td className="px-3 py-2">{t.decision && <Chip cls={DEC_CHIP[t.decision.status]}>{DEC_LABEL[t.decision.status]}</Chip>}</td>
                      <td className="px-3 py-2 text-[12px] text-slate-600">{t.decision?.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-2 font-mono text-[11px] text-slate-500">
              launch: {r.server.command ? [r.server.command, ...r.server.args].join(' ') : 'remote server: not launchable through the stdio proxy'}
            </p>
          </td>
        </tr>
      )}
    </>
  )
}

function UploadPanel({ existing, onClose, onAdd }: { existing: string[]; onClose: () => void; onAdd: (e: RegistryEntry[]) => void }) {
  const [text, setText] = useState('')
  const [context, setContext] = useState<ContainmentContext>('workspace')
  const [owner, setOwner] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)
  const parsed = useMemo(() => parseMcpInput(text), [text])

  const candidates = parsed.servers.map((s) => {
    const tools = parsed.tools.filter((t) => t.server === s.name).map((t) => ({ name: t.name, description: t.description }))
    const problem =
      s.transport !== 'stdio' || !s.command
        ? 'Remote server: front it with your own gateway; the stdio proxy cannot wrap it.'
        : tools.length === 0
          ? 'No tools listed. Add a "tools" array or paste the tools/list response.'
          : existing.includes(s.name)
            ? 'A server with this name is already registered.'
            : null
    // Managed clients launch servers from an arbitrary working directory, so relative paths break on endpoints.
    const relative = [s.command ?? '', ...s.args].some((a) => /^\.{1,2}[\\/]/.test(a))
    return { s, tools, problem, warn: relative ? 'Uses a relative path; use an absolute install path before rolling out.' : null }
  })
  const ok = candidates.filter((c) => !c.problem)
  const errors = [...parsed.errors, ...(text.trim() && parsed.format !== 'mcp-config' ? ['Paste an mcpServers config so AirLock knows how to launch each server.'] : [])]

  const add = () =>
    onAdd(
      ok.map(({ s, tools }) => ({
        server: {
          id: s.name,
          name: s.name,
          category: 'Uploaded',
          blurb: 'Uploaded by an administrator',
          glyph: '🧩',
          tile: '',
          context,
          command: s.command!,
          args: s.args,
          tools,
        },
        status: 'pending' as const,
        owner: owner.trim() || 'Unassigned',
        classification: context === 'health' || context === 'payments' ? 'Restricted' : 'Confidential',
        source: 'uploaded' as const,
      })),
    )

  return (
    <Card className="mb-4 p-4">
      <div className="mb-3 flex items-start justify-between gap-3">
        <div>
          <p className="font-medium text-slate-900">Upload an MCP server</p>
          <p className="text-[12.5px] text-slate-500">
            Paste or upload an <code className="font-mono">mcpServers</code> config with each server&rsquo;s tools. It is parsed in this browser and never sent anywhere.
            New servers start as <b>Pending review</b>.
          </p>
        </div>
        <button type="button" onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-700" aria-label="Close">
          <X size={16} />
        </button>
      </div>
      <div className="grid gap-3 lg:grid-cols-[1fr_260px]">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          spellCheck={false}
          placeholder={'{\n  "mcpServers": {\n    "knowledge": {\n      "command": "node",\n      "args": ["./knowledge-mcp.js"],\n      "tools": [{ "name": "search_docs", "description": "Search the intranet" }]\n    }\n  }\n}'}
          className="h-44 w-full rounded-lg border-0 bg-slate-50 p-3 font-mono text-[12px] text-slate-800 ring-1 ring-slate-200 focus:ring-2 focus:ring-teal-700"
        />
        <div className="flex flex-col gap-2.5">
          <label className="text-[12px] font-medium text-slate-600">
            Used for
            <select value={context} onChange={(e) => setContext(e.target.value as ContainmentContext)} className="mt-1 w-full rounded-md border-0 bg-white py-1.5 text-[12.5px] ring-1 ring-slate-300 focus:ring-2 focus:ring-teal-700">
              {UPLOAD_CONTEXTS.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label}
                </option>
              ))}
            </select>
          </label>
          <label className="text-[12px] font-medium text-slate-600">
            Owner group
            <input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="e.g. Knowledge Platform" className="mt-1 w-full rounded-md border-0 py-1.5 text-[12.5px] ring-1 ring-slate-300 focus:ring-2 focus:ring-teal-700" />
          </label>
          <input
            ref={fileRef}
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) void f.text().then(setText)
              e.target.value = ''
            }}
          />
          <Btn onClick={() => fileRef.current?.click()}>
            <Upload size={13} /> Choose file
          </Btn>
          <Btn primary disabled={ok.length === 0} onClick={add}>
            Add {ok.length || ''} to registry
          </Btn>
        </div>
      </div>
      {(errors.length > 0 || candidates.some((c) => c.problem)) && (
        <ul className="mt-3 space-y-1 text-[12px]">
          {errors.map((e) => (
            <li key={e} className="text-red-700">{e}</li>
          ))}
          {candidates.filter((c) => c.problem).map((c) => (
            <li key={c.s.name} className="text-amber-800">
              <b>{c.s.name}</b>: {c.problem}
            </li>
          ))}
        </ul>
      )}
      {ok.some((c) => c.warn) && (
        <ul className="mt-3 space-y-1 text-[12px] text-amber-800">
          {ok.filter((c) => c.warn).map((c) => (
            <li key={c.s.name}>
              <b>{c.s.name}</b>: {c.warn}
            </li>
          ))}
        </ul>
      )}
      {ok.length > 0 && (
        <p className="mt-3 text-[12px] text-emerald-700">
          Ready: {ok.map((c) => `${c.s.name} (${c.tools.length} tools)`).join(', ')}
        </p>
      )}
    </Card>
  )
}

/* ───────────────────────── policies ───────────────────────── */

function Policies({ tabs, api, evaluate }: { tabs: ScenarioTab[]; api: ScenarioRunsApi; evaluate: Evaluate }) {
  const [tabId, setTabId] = useState(tabs[0].id)
  const tab = tabs.find((t) => t.id === tabId) ?? tabs[0]
  const [selectedId, setSelectedId] = useState(tab.scenarios[0].id)
  const selected = tab.scenarios.find((s) => s.id === selectedId) ?? tab.scenarios[0]
  const [proofFor, setProofFor] = useState<ScenarioSpec | null>(null)

  return (
    <>
      <PageHead
        title="Policies"
        sub="One Rego policy, compiled to WebAssembly, decides every tool call. Select a control to see exactly how it was decided."
        action={
          <Btn disabled={!api.ready} onClick={() => api.runMany(tab.scenarios)}>
            <PlayCircle size={14} /> Re-evaluate
          </Btn>
        }
      />
      <div className="mb-3 flex gap-1 overflow-x-auto border-b border-slate-200 scrollbar-none">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setTabId(t.id)
              setSelectedId(t.scenarios[0].id)
            }}
            className={`-mb-px shrink-0 border-b-2 px-3 py-2 text-[12.5px] font-medium ${
              t.id === tab.id ? 'border-teal-700 text-teal-700' : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_380px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Card className="overflow-x-auto">
            <table className="w-full min-w-[500px] text-left">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11.5px] text-slate-500">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Control</th>
                  <th className="px-3 py-2.5 font-medium">Data lineage</th>
                  <th className="px-3 py-2.5 font-medium">Decision</th>
                  <th className="px-3 py-2.5 font-medium">Impact</th>
                  <th className="px-4 py-2.5 text-right font-medium">µs</th>
                </tr>
              </thead>
              <tbody>
                {tab.scenarios.map((spec) => {
                  const run = api.runs[spec.id]
                  const d = run?.phase === 'done' ? run : null
                  const active = spec.id === selected.id
                  return (
                    <tr
                      key={spec.id}
                      onClick={() => setSelectedId(spec.id)}
                      className={`cursor-pointer border-b border-slate-100 last:border-0 ${active ? 'bg-teal-50/60' : 'hover:bg-slate-50'}`}
                    >
                      <td className="px-4 py-2.5">
                        <span className="font-medium text-slate-900">{spec.title}</span>
                        <span className="block font-mono text-[11px] text-slate-500">{spec.input.action}</span>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600">
                        {spec.input.taint_lineage.length ? spec.input.taint_lineage.join(', ') : '—'}
                      </td>
                      <td className="px-3 py-2.5">
                        {d ? <Chip cls={DEC_CHIP[d.decision.status]}>{DEC_LABEL[d.decision.status]}</Chip> : <span className="text-slate-500">…</span>}
                      </td>
                      <td className="px-3 py-2.5 text-[12px] text-slate-600 capitalize">{d?.decision.blast_radius.toLowerCase()}</td>
                      <td className="px-4 py-2.5 text-right font-mono text-[12px] text-slate-500 tabular-nums">{d?.latencyUs ?? ''}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </Card>
          <Assurance scenarios={tab.scenarios} evaluate={evaluate} ready={api.ready} />
        </div>
        <Trace spec={selected} api={api} onProof={() => setProofFor(selected)} />
      </div>
      {proofFor && <ProofModal spec={proofFor} api={api} onClose={() => setProofFor(null)} />}
    </>
  )
}

function Trace({ spec, api, onProof }: { spec: ScenarioSpec; api: ScenarioRunsApi; onProof: () => void }) {
  const run = api.runs[spec.id]
  const d = run?.phase === 'done' ? run : null
  const input = d?.input ?? spec.input
  const rows: [string, string, string?][] = [
    ['Capability', input.action],
    ['Data lineage', input.taint_lineage.length ? input.taint_lineage.join(', ') : 'none claimed'],
    ['Attestation', input.attestation_scheme ? `${input.attestation_scheme} (verified upstream)` : 'none'],
  ]
  if (input.amount !== undefined) rows.push(['Amount vs limit', `${input.amount.toLocaleString()} ${input.limit !== undefined && input.amount > input.limit ? '>' : '≤'} ${input.limit?.toLocaleString()}`])
  if (d) {
    rows.push(
      ['Output lineage', d.decision.output_taint_lineage.join(', ') || '—'],
      ['Evaluated in', `${d.latencyUs} µs, on device`],
      ['Receipt hash', truncateMiddle(d.hashHex, 12)],
      ['Signature', d.verified === true ? 'ES256 · verified' : d.verified === false ? 'ES256 · INVALID' : 'ES256', d.verified === false ? 'text-red-700' : d.verified ? 'text-emerald-700' : undefined],
      ['Audit chain', d.ledgerHead ? `#${d.ledgerSeq} · ${truncateMiddle(d.ledgerHead, 8)}` : 'unavailable in this browser'],
    )
  }
  return (
    <Card className="flex flex-col self-start">
      <div className="flex items-start justify-between gap-2 border-b border-slate-200 px-4 py-3">
        <div>
          <p className="text-[11.5px] font-medium text-slate-500">Decision detail</p>
          <p className="font-medium text-slate-900">{spec.title}</p>
        </div>
        {d && <Chip cls={DEC_CHIP[d.decision.status]}>{DEC_LABEL[d.decision.status]}</Chip>}
      </div>
      <p className="px-4 pt-3 text-[12.5px] text-slate-600">{spec.policySummary.replace(/^Policy:\s*/, '')}</p>
      <dl className="grid grid-cols-[112px_1fr] gap-x-3 gap-y-2 px-4 py-3 text-[12px]">
        {rows.map(([k, v, tone]) => (
          <div key={k} className="contents">
            <dt className="text-slate-500">{k}</dt>
            <dd className={`font-mono break-all ${tone ?? 'text-slate-800'}`}>{v}</dd>
          </div>
        ))}
      </dl>
      {d && <p className="mx-4 rounded-md bg-slate-50 px-3 py-2 text-[12px] text-slate-700 ring-1 ring-slate-200">{d.decision.reason}</p>}
      <div className="grid grid-cols-3 gap-2 p-4">
        <Btn disabled={!api.ready} onClick={() => void api.run(spec)}>
          <RotateCcw size={13} /> Re-run
        </Btn>
        <Btn disabled={!d} onClick={onProof}>
          <FileSearch size={13} /> Receipt
        </Btn>
        <Btn disabled={!d} onClick={() => void api.toggleTamper(spec)} title="Alter the sealed receipt and re-verify its signature">
          <ShieldAlert size={13} /> {d?.tampered ? 'Restore' : 'Tamper'}
        </Btn>
      </div>
    </Card>
  )
}

/**
 * Adversarial variants of each control, evaluated live against the same
 * policy.wasm. Invariant: an attacker-controlled change (injected untrusted
 * taint, inflated amount, stripped attestation, spoofed action name) must never
 * yield a MORE permissive decision than the clean baseline.
 */
function Assurance({ scenarios, evaluate, ready }: { scenarios: ScenarioSpec[]; evaluate: Evaluate; ready: boolean }) {
  const variants = useMemo(
    () =>
      [
        { id: 'inject', label: 'Injected untrusted data', make: (i: PolicyInput) => ({ ...i, taint_lineage: [...new Set([...i.taint_lineage, 'UNTRUSTED_EXTERNAL'])] }) },
        { id: 'inflate', label: '10× amount', make: (i: PolicyInput) => (i.limit === undefined ? null : { ...i, amount: Math.max(i.amount ?? 0, i.limit) * 10 + 1 }) },
        {
          id: 'strip',
          label: 'Attestation removed',
          make: (i: PolicyInput) => {
            if (!i.attestation_scheme) return null
            const rest: PolicyInput = { action: i.action, taint_lineage: i.taint_lineage }
            if (i.amount !== undefined) rest.amount = i.amount
            if (i.limit !== undefined) rest.limit = i.limit
            return rest
          },
        },
        { id: 'spoof', label: 'Spoofed capability', make: (i: PolicyInput) => ({ ...i, action: `${i.action}_v2` }) },
      ] as const,
    [],
  )
  const rows = useMemo(() => {
    if (!ready) return []
    return scenarios.map((spec) => {
      const base = evaluate(spec.input)
      const cells = variants.map((v) => {
        const input = v.make(spec.input)
        if (!input) return null
        const dec = evaluate(input)
        return { dec, escalation: !!(base && dec && RANK[dec.status] > RANK[base.status]) }
      })
      return { spec, cells }
    })
  }, [scenarios, evaluate, ready, variants])
  const probes = rows.flatMap((r) => r.cells).filter(Boolean).length
  const escalations = rows.flatMap((r) => r.cells).filter((c) => c?.escalation).length

  return (
    <Card className="overflow-x-auto">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
        <div>
          <p className="font-medium text-slate-900">Adversarial assurance</p>
          <p className="text-[12px] text-slate-500">Attacker-shaped variants of each control. None may be more permissive than the original.</p>
        </div>
        <Chip cls={escalations ? DEC_CHIP.DENY : DEC_CHIP.ALLOW}>
          {escalations ? <ShieldAlert size={12} /> : <ShieldCheck size={12} />} {probes} probes · {escalations} escalations
        </Chip>
      </div>
      <table className="w-full min-w-[560px] text-left text-[12px]">
        <thead className="text-[11px] text-slate-500">
          <tr>
            <th className="px-4 py-2 font-medium">Control</th>
            {variants.map((v) => (
              <th key={v.id} className="px-3 py-2 font-medium">{v.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(({ spec, cells }) => (
            <tr key={spec.id} className="border-t border-slate-100">
              <td className="px-4 py-2 text-slate-800">{spec.title}</td>
              {cells.map((c, i) => (
                <td key={variants[i].id} className="px-3 py-2">
                  {!c ? (
                    <span className="text-slate-300">n/a</span>
                  ) : c.dec ? (
                    <Chip cls={c.escalation ? 'bg-red-600 text-white ring-red-700' : DEC_CHIP[c.dec.status]}>{DEC_LABEL[c.dec.status]}</Chip>
                  ) : (
                    <span className="text-slate-500">no result</span>
                  )}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      <p className="border-t border-slate-100 px-4 py-2 text-[11.5px] text-slate-500">
        Probes are evaluated, not signed, and complement the committed <code className="font-mono">opa test</code> suite.
      </p>
    </Card>
  )
}

/* ───────────────────────── rollout ───────────────────────── */

function Rollout({ registry, role, policyHash }: { registry: RegistryEntry[]; role: Role; policyHash: string | null }) {
  const [platform, setPlatform] = useState<Platform>('windows')
  const [requireMdm, setRequireMdm] = useState(true)
  const [edr, setEdr] = useState('')
  const [part, setPart] = useState<'hooks' | 'servers'>('hooks')
  const [services, setServices] = useState('')
  const [file, setFile] = useState<'script' | 'detect' | 'mcp' | 'settings' | 'maps'>('script')
  const spec = platformSpec(platform)
  const approved = useMemo(() => registry.filter((r) => r.status === 'approved' && r.server.command).map((r) => r.server), [registry])
  const blocked = useMemo(() => registry.filter((r) => r.status === 'blocked').map((r) => r.server), [registry])
  const edrOk = edr === '' || /^[A-Za-z0-9._-]{1,64}$/.test(edr)
  const isAdmin = role === 'admin'
  const names = services.split(/[\s,]+/).filter(Boolean)
  const servicesOk = names.every((n) => /^[a-z0-9][a-z0-9-]{0,63}$/.test(n))
  const hooks = policyHash && edrOk && servicesOk ? buildHookRollout({ platform, policySha256: policyHash, posture: { requireMdm, edrProcess: edr || undefined }, services: names }) : null

  const bundle = useMemo(() => {
    if (!policyHash || !edrOk) return null
    return buildRollout({ approved, blocked, platform, policySha256: policyHash, posture: { requireMdm, edrProcess: edr || undefined } })
  }, [policyHash, platform, requireMdm, edr, edrOk, approved, blocked])

  const shown =
    part === 'hooks'
      ? hooks && (file === 'detect'
        ? { name: platform === 'windows' ? 'Detect-AirLock.ps1' : 'detect-airlock.sh', text: hooks.detect, type: 'text/plain' }
        : { name: spec.scriptName, text: hooks.script, type: 'text/plain' })
      : !bundle
      ? null
      : file === 'script'
        ? { name: spec.scriptName, text: bundle.script, type: 'text/plain' }
        : file === 'mcp'
          ? { name: 'managed-mcp.json', text: bundle.managedMcp, type: 'application/json' }
          : file === 'settings'
            ? { name: '60-airlock-mcp.json', text: bundle.managedSettings, type: 'application/json' }
            : { name: 'tool maps', text: bundle.maps.map((m) => `// ${m.file}\n${m.json}`).join('\n\n'), type: 'text/plain' }

  return (
    <>
      <PageHead
        title="Devices & rollout"
        sub="Install AirLock on company computers with the tools you already use, pinned to this exact policy. These files are for Claude Code."
      />

      <div role="group" aria-label="What to roll out" className="mb-4 grid gap-3 md:grid-cols-2">
        {(
          [
            ['hooks', 'Every tool call', 'Start here. AirLock checks every tool call in Claude Code, for everyone on the computer.'],
            ['servers', 'Which MCP servers may start', 'Optional, and separate. Only the servers you approved can start, each behind the AirLock proxy.'],
          ] as const
        ).map(([id, title, body]) => (
          <button
            key={id}
            type="button"
            aria-pressed={part === id}
            onClick={() => {
              setPart(id)
              setFile('script')
            }}
            className={`rounded-lg bg-white p-4 text-left ring-1 ${part === id ? 'ring-2 ring-teal-700' : 'ring-slate-200 hover:ring-slate-400'}`}
          >
            <span className="block font-medium text-slate-900">{title}</span>
            <span className="text-[12.5px] text-slate-600">{body}</span>
          </button>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-[320px_1fr]">
        <div className="flex flex-col gap-4">
          <Card className="p-4">
            <p className="mb-2 text-[12px] font-medium text-slate-500">1 · Platform</p>
            <div className="grid grid-cols-3 gap-1 rounded-lg bg-slate-100 p-1">
              {PLATFORMS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setPlatform(p.id)}
                  className={`rounded-md py-1.5 text-[12px] font-medium ${platform === p.id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-800'}`}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <p className="mt-2 text-[12px] text-slate-500">Deploy with {spec.mdm}.</p>
          </Card>

          <Card className="p-4">
            <p className="mb-3 text-[12px] font-medium text-slate-500">2 · Device posture gate</p>
            <label className="flex items-start gap-2.5">
              <input type="checkbox" checked={requireMdm} onChange={(e) => setRequireMdm(e.target.checked)} className="mt-0.5 rounded text-teal-700 focus:ring-teal-700" />
              <span>
                <span className="block font-medium text-slate-900">Require MDM enrollment</span>
                <span className="block text-[12px] text-slate-500">
                  {platform === 'linux' ? 'No standard check on Linux: scope the job in your fleet tool.' : 'Installer stops on unmanaged devices.'}
                </span>
              </span>
            </label>
            <label className="mt-3 block">
              <span className="block font-medium text-slate-900">Require EDR sensor running</span>
              <span className="block text-[12px] text-slate-500">{platform === 'windows' ? 'Windows service name' : 'Process name'} of your EDR agent. Leave empty to skip.</span>
              <input
                value={edr}
                onChange={(e) => setEdr(e.target.value.trim())}
                placeholder={platform === 'windows' ? 'service name' : 'process name'}
                className={`mt-1.5 w-full rounded-md border-0 py-1.5 font-mono text-[12px] ring-1 focus:ring-2 focus:ring-teal-700 ${edrOk ? 'ring-slate-300' : 'ring-red-500'}`}
              />
            </label>
          </Card>

          <Card className="p-4">
            <p className="mb-2 text-[12px] font-medium text-slate-500">3 · What ships</p>
            {part === 'hooks' ? <>
              <label className="block">
                <span className="block font-medium text-slate-900">Connected services your agents may use</span>
                <span className="block text-[12px] text-slate-500">Names from the directory under Check MCP tools, with commas. All others are refused.</span>
                <input
                  value={services}
                  onChange={(e) => setServices(e.target.value)}
                  placeholder="github, slack"
                  className={`mt-1.5 w-full rounded-md border-0 py-1.5 font-mono text-[12px] ring-1 focus:ring-2 focus:ring-teal-700 ${servicesOk ? 'ring-slate-300' : 'ring-red-500'}`}
                />
              </label>
              <p className="mt-3 flex items-center gap-2 text-[12.5px]"><Fingerprint size={14} className="text-slate-500" /> Policy pinned: <span className="font-mono">{policyHash ? policyHash.slice(0, 10) : '…'}</span></p>
            </> : <ul className="space-y-1.5 text-[12.5px]">
              <li className="flex items-center gap-2"><CheckCircle2 size={14} className="text-emerald-600" /> {approved.length} approved servers, wrapped</li>
              <li className="flex items-center gap-2"><Ban size={14} className="text-slate-500" /> {blocked.length} blocked by name</li>
              <li className="flex items-center gap-2"><Lock size={14} className="text-slate-500" /> User and project MCP configs ignored</li>
              <li className="flex items-center gap-2"><Fingerprint size={14} className="text-slate-500" /> Policy pinned: <span className="font-mono">{policyHash ? policyHash.slice(0, 10) : '…'}</span></li>
            </ul>}
          </Card>
        </div>

        <Card className="flex min-w-0 flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-3 py-2">
            <div className="flex gap-1">
              {(part === 'hooks'
                ? ([
                    ['script', spec.scriptName],
                    ['detect', 'Detection script'],
                  ] as const)
                : ([
                    ['script', spec.scriptName],
                    ['mcp', 'managed-mcp.json'],
                    ['settings', '60-airlock-mcp.json'],
                    ['maps', 'Tool maps'],
                  ] as const)
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setFile(id)}
                  className={`rounded-md px-2.5 py-1 font-mono text-[11.5px] ${file === id ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-100'}`}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="flex gap-1.5">
              <Btn
                disabled={!shown || !isAdmin}
                title={isAdmin ? undefined : NOT_ALLOWED}
                onClick={() => {
                  if (!shown) return
                  if (file === 'maps' && bundle) for (const m of bundle.maps) downloadText(m.file, m.json)
                  else downloadText(shown.name, shown.text, shown.type)
                }}
                primary
              >
                <Download size={13} /> Download {file === 'maps' ? `${bundle?.maps.length ?? 0} maps` : 'file'}
              </Btn>
              {part === 'servers' && <a href={`${import.meta.env.BASE_URL}policy.wasm`} download="policy.wasm" className="inline-flex items-center gap-1.5 rounded-md bg-white px-3 py-1.5 text-[12.5px] font-medium text-slate-700 ring-1 ring-slate-300 hover:bg-slate-50">
                <Download size={13} /> policy.wasm
              </a>}
            </div>
          </div>
          <pre className="max-h-[440px] min-h-[320px] flex-1 overflow-auto bg-slate-950 p-4 font-mono text-[11.5px] leading-relaxed text-slate-200">
            {shown ? shown.text : part === 'hooks' && !servicesOk ? 'Service names may only contain small letters, digits and dashes.' : edrOk ? 'Hashing policy.wasm…' : 'EDR name may only contain letters, digits, dot, dash and underscore.'}
          </pre>
          {part === 'hooks' && hooks && <div className="grid gap-4 border-t border-slate-200 p-4 text-[13px] text-slate-700">
            <div className="min-w-0">
              <p className="mb-1 font-medium text-slate-900">{platform === 'windows' ? 'In Intune' : platform === 'macos' ? 'In Jamf Pro' : 'In your fleet tool'}</p>
              {platform === 'windows' ? <ol className="list-decimal space-y-1 pl-5">
                <li>Use computers with Windows Pro, Enterprise or Education. Intune can&rsquo;t install apps like this one on Windows Home.</li>
                <li>Install Node.js for the whole computer first, as its own app. Make this app depend on it.</li>
                <li>Package {spec.scriptName} with Microsoft&rsquo;s Win32 Content Prep Tool. Add it as a Windows app (Win32), with the System install behavior.</li>
                <li>Copy the two commands below.</li>
                <li>For the detection rule, choose a custom detection script and upload the one from the tab above.</li>
                <li>Assign it to a small test group before everyone else.</li>
              </ol> : <p>Install Node.js for the whole computer first. Then run {spec.scriptName} as root, on a few test computers before everyone else. The detection script tells your tool whether it worked.</p>}
            </div>
            {([['Install command', hooks.install], ['Uninstall command', hooks.uninstall]] as const).map(([label, command]) => (
              <div key={label} className="min-w-0">
                <p className="mb-1 font-medium text-slate-900">{label}</p>
                <code className="block rounded-md bg-slate-900 px-3 py-2 font-mono text-[12px] break-all text-slate-100">{command}</code>
              </div>
            ))}
            <p><strong className="text-slate-900">Check a computer:</strong> type <code className="font-mono">/status</code> in Claude Code. It should list Enterprise managed settings. You need Claude Code 2.1.295 or later.</p>
            <p><strong className="text-slate-900">Not tested yet through Intune or Jamf.</strong> {platform === 'macos' ? 'The Mac script has not been run yet.' : 'The script was tested on Windows 11 and Ubuntu, without a fleet tool.'}</p>
          </div>}
          {part === 'servers' && <div className="grid gap-3 border-t border-slate-200 p-4 text-[12px] text-slate-600 md:grid-cols-3">
            <div>
              <p className="mb-1 font-medium text-slate-900">Package</p>
              The script, <code className="font-mono">policy.wasm</code>, <code className="font-mono">airlock-mcp-proxy.mjs</code> and its{' '}
              <code className="font-mono">node_modules</code> from the repo, as one {platform === 'windows' ? 'Intune Win32 app' : platform === 'macos' ? 'Jamf package + policy' : 'fleet job'}, run as {platform === 'windows' ? 'SYSTEM' : 'root'}.
            </div>
            <div>
              <p className="mb-1 font-medium text-slate-900">Tamper resistance</p>
              The installer refuses any policy.wasm whose SHA-256 differs from the pin, and leaves {spec.installDir} and {spec.managedDir} writable only by administrators.
            </div>
            <div>
              <p className="mb-1 font-medium text-slate-900">Verify on a device</p>
              <code className="font-mono">claude mcp list</code> shows only AirLock-wrapped servers, and <code className="font-mono">claude mcp add</code> is refused. Its settings are in <code className="font-mono">{MCP_DROP_IN}</code>, so your own stay.
            </div>
          </div>}
        </Card>
      </div>

      <Card className="mt-4 flex flex-wrap items-center gap-4 p-4">
        <Building2 size={20} className="text-slate-500" />
        <div className="min-w-0 flex-1">
          <p className="font-medium text-slate-900">Run this console inside your tenant</p>
          <p className="text-[12.5px] text-slate-500">
            It is a static site with no backend: policy evaluation, signing and the audit chain all run in the browser. Build it and serve <code className="font-mono">dist/</code> behind your SSO access proxy or enterprise browser.
          </p>
        </div>
        <code className="rounded-md bg-slate-900 px-3 py-2 font-mono text-[12px] text-slate-100">npm ci &amp;&amp; npm run build:public</code>
      </Card>
    </>
  )
}

/* ───────────────────────── audit ───────────────────────── */

function Audit({ api, specs, signingKey }: { api: ScenarioRunsApi; specs: ScenarioSpec[]; signingKey: SigningKeyState }) {
  const [filter, setFilter] = useState<'all' | DecisionStatus>('all')
  const [proofFor, setProofFor] = useState<ScenarioSpec | null>(null)
  const rows = specs
    .map((spec) => ({ spec, run: api.runs[spec.id] }))
    .flatMap(({ spec, run }) => (run?.phase === 'done' ? [{ spec, run }] : []))
    .filter(({ run }) => filter === 'all' || run.decision.status === filter)
    .sort((a, b) => (b.run.ledgerSeq ?? 0) - (a.run.ledgerSeq ?? 0))

  return (
    <>
      <PageHead
        title="Audit & SIEM"
        sub="Every decision becomes a signed receipt appended to a hash-chained log. Export it as OCSF-aligned NDJSON for your SIEM; anyone with the public key can verify it offline."
        action={
          <div className="flex gap-1.5">
            <Btn onClick={() => void exportLedgerNdjson()}>
              <Download size={13} /> Export NDJSON
            </Btn>
          </div>
        }
      />
      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        {(['all', 'DENY', 'CHALLENGE_REQUIRED', 'ALLOW'] as const).map((f) => (
          <button
            key={f}
            type="button"
            onClick={() => setFilter(f)}
            className={`rounded-md px-2.5 py-1 text-[12px] font-medium ${filter === f ? 'bg-slate-900 text-white' : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50'}`}
          >
            {f === 'all' ? 'All decisions' : DEC_LABEL[f]}
          </button>
        ))}
        <span className="ml-auto flex items-center gap-1.5 text-[12px] text-slate-500">
          <KeyRound size={13} /> verify with kid <span className="font-mono">{signingKey.phase === 'ready' ? truncateMiddle(signingKey.thumbprint, 6) : '…'}</span>
        </span>
      </div>
      <Card className="max-h-[560px] overflow-auto">
        <table className="w-full min-w-[760px] text-left">
          <thead className="sticky top-0 border-b border-slate-200 bg-slate-50 text-[11.5px] text-slate-500">
            <tr>
              <th className="px-4 py-2.5 font-medium">Seq</th>
              <th className="px-3 py-2.5 font-medium">Capability</th>
              <th className="px-3 py-2.5 font-medium">Decision</th>
              <th className="px-3 py-2.5 font-medium">Severity</th>
              <th className="px-3 py-2.5 font-medium">Signature</th>
              <th className="px-3 py-2.5 font-medium">Receipt</th>
              <th className="px-4 py-2.5" />
            </tr>
          </thead>
          <tbody>
            {rows.map(({ spec, run }) => (
              <tr key={spec.id} className="border-b border-slate-100 last:border-0 hover:bg-slate-50">
                <td className="px-4 py-2 font-mono text-[12px] text-slate-500">{run.ledgerSeq ?? '—'}</td>
                <td className="px-3 py-2">
                  <span className="font-mono text-[12px] text-slate-900">{spec.input.action}</span>
                  <span className="block text-[11.5px] text-slate-500">{spec.title}</span>
                </td>
                <td className="px-3 py-2"><Chip cls={DEC_CHIP[run.decision.status]}>{DEC_LABEL[run.decision.status]}</Chip></td>
                <td className="px-3 py-2 text-[12px] capitalize text-slate-600">{run.decision.blast_radius.toLowerCase()}</td>
                <td className="px-3 py-2 text-[12px]">
                  {run.verified === true ? (
                    <span className="flex items-center gap-1 text-emerald-700"><ClipboardCheck size={13} /> valid</span>
                  ) : run.verified === false ? (
                    <span className="flex items-center gap-1 text-red-700"><ShieldAlert size={13} /> invalid</span>
                  ) : (
                    <span className="text-slate-500">…</span>
                  )}
                </td>
                <td className="px-3 py-2 font-mono text-[11.5px] text-slate-500">{run.hashHex.slice(0, 12)}</td>
                <td className="px-4 py-2 text-right">
                  <button type="button" onClick={() => setProofFor(spec)} className="text-[12px] font-medium text-teal-700 hover:underline">
                    View
                  </button>
                </td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  <Activity size={16} className="mx-auto mb-1" /> No decisions yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Card>
      <p className="mt-2 text-[11.5px] text-slate-500">
        Records use OCSF 1.6.0 field names under class 3003 (Authorize Session); AirLock-specific fields sit in <code className="font-mono">unmapped</code>. This is an alignment, not a certified OCSF integration.
        On endpoints, the proxy writes the same receipts to <code className="font-mono">airlock-receipts.ndjson</code> in the user&rsquo;s AirLock folder for your log shipper to collect.
      </p>
      {proofFor && <ProofModal spec={proofFor} api={api} onClose={() => setProofFor(null)} />}
    </>
  )
}

/* ───────────────────────── identity ───────────────────────── */

function Identity({ role }: { role: Role }) {
  const MATRIX: [string, Record<Role, boolean>][] = [
    ['View posture, policies and audit trail', { admin: true, approver: true, auditor: true }],
    ['Export the signed audit trail', { admin: true, approver: true, auditor: true }],
    ['Approve step-up requests (passkey)', { admin: true, approver: true, auditor: false }],
    ['Approve, block or upload MCP servers', { admin: true, approver: false, auditor: false }],
    ['Pin policy and build device rollout', { admin: true, approver: false, auditor: false }],
  ]
  return (
    <>
      <PageHead
        title="Identity & access"
        sub="Sign-in comes from your identity provider. Each AirLock role maps to one IdP group, so access follows your joiner, mover and leaver process."
      />
      <div className="grid gap-4 xl:grid-cols-[1fr_1fr]">
        <Card>
          <div className="border-b border-slate-200 px-4 py-3">
            <p className="font-medium text-slate-900">Role mapping</p>
          </div>
          <table className="w-full text-left text-[12.5px]">
            <thead className="text-[11.5px] text-slate-500">
              <tr>
                <th className="px-4 py-2 font-medium">AirLock role</th>
                <th className="px-4 py-2 font-medium">IdP group (SAML / OIDC groups claim)</th>
              </tr>
            </thead>
            <tbody>
              {ROLES.map((r) => (
                <tr key={r.id} className={`border-t border-slate-100 ${r.id === role ? 'bg-teal-50/60' : ''}`}>
                  <td className="px-4 py-2.5 font-medium text-slate-900">{r.label}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600">{r.group}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card>
          <div className="border-b border-slate-200 px-4 py-3">
            <p className="font-medium text-slate-900">Permissions</p>
          </div>
          <table className="w-full text-left text-[12.5px]">
            <thead className="text-[11.5px] text-slate-500">
              <tr>
                <th className="px-4 py-2 font-medium">Action</th>
                {ROLES.map((r) => (
                  <th key={r.id} className={`px-2 py-2 text-center font-medium ${r.id === role ? 'text-teal-700' : ''}`}>{r.label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {MATRIX.map(([label, can]) => (
                <tr key={label} className="border-t border-slate-100">
                  <td className="px-4 py-2 text-slate-700">{label}</td>
                  {ROLES.map((r) => (
                    <td key={r.id} className="px-2 py-2 text-center">
                      {can[r.id] ? <CheckCircle2 size={15} className="mx-auto text-emerald-600" /> : <span className="text-slate-300">—</span>}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>
      <Card className="mt-4 p-4 text-[12.5px] text-slate-600">
        <p className="mb-1 font-medium text-slate-900">How enforcement is split</p>
        <ul className="list-disc space-y-1 pl-5">
          <li><b>Who</b> the user is: your IdP and the SSO access proxy in front of this console. The role picker above previews each role; this open-source build does not read IdP claims itself.</li>
          <li><b>Which device</b>: your MDM and EDR. The rollout installer refuses to run on devices that fail the posture gate.</li>
          <li><b>What the agent may do</b>: AirLock. Enforced on the device by the proxy, before the tool runs, regardless of who is signed in.</li>
          <li><b>Who approved a risky action</b>: a WebAuthn passkey assertion bound into the signed receipt.</li>
        </ul>
      </Card>
    </>
  )
}
