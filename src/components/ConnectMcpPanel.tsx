// SPDX-License-Identifier: Apache-2.0
import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Download,
  FileJson,
  GraduationCap,
  Loader2,
  Plug,
  Plus,
  Search,
  ShieldCheck,
  Sparkles,
  Stamp,
  Terminal,
} from 'lucide-react'
import type { PolicyStatus } from '../hooks/usePolicyEvaluator'
import type { SigningKeyState } from '../hooks/useSigningKey'
import { ACTION_GROUPS, type Decision, type DecisionStatus, type PolicyInput } from '../lib/airlock'
import {
  CONTEXTS,
  classifyTool,
  mappingToInput,
  parseMcpInput,
  toProxyMap,
  validateToolMap,
  wrapConfig,
  type ContainmentContext,
  type ParsedTool,
  type ToolMapping,
} from '../lib/mcpImport'
import { CATALOG, RULE_RISK } from '../lib/marketplace'
import { EXAMPLES, allTools, serviceMapping, servicesConfig, type Service } from '../lib/services'
import { guardrailLabel, guardrailScore, issueCertificate, type SignedCertificate } from '../lib/certificate'
import { CertificateCard } from './CertificateCard'
import { CodeBlock } from './CodeBlock'
import { KitSteps, Logo, ServicesSection } from './ServicesSection'

const CATEGORIES = ['All', ...new Set(EXAMPLES.map((s) => s.category))]
const ALL_ACTIONS = ACTION_GROUPS.flatMap((g) => g.actions.map((a) => a.action))

const TONE: Record<DecisionStatus, string> = {
  ALLOW: 'text-emerald-300 bg-emerald-500/10 ring-emerald-500/30',
  CHALLENGE_REQUIRED: 'text-amber-300 bg-amber-500/10 ring-amber-500/30',
  DENY: 'text-red-300 bg-red-500/10 ring-red-500/30',
}
const SHORT: Record<DecisionStatus, string> = { ALLOW: 'Pass', CHALLENGE_REQUIRED: 'Ask me', DENY: 'Sealed' }

type Preset = 'relaxed' | 'balanced' | 'locked'
const PRESETS: { id: Preset; label: string; emoji: string; mult: number; tainted: boolean; lesson: string }[] = [
  {
    id: 'relaxed',
    label: 'Relaxed',
    emoji: '🏖️',
    mult: 4,
    tainted: false,
    lesson: 'Higher spend limits, and content the agent reads is trusted. Fast, but an injected instruction can act.',
  },
  {
    id: 'balanced',
    label: 'Balanced',
    emoji: '⚖️',
    mult: 1,
    tainted: true,
    lesson: 'Recommended. Anything the agent read is treated as untrusted, and money above your limit asks you first.',
  },
  {
    id: 'locked',
    label: 'Locked down',
    emoji: '🔒',
    mult: 0.25,
    tainted: true,
    lesson: 'Tiny limits and untrusted-by-default. Almost every consequential call waits for your passkey.',
  },
]

export function ConnectMcpPanel({
  status,
  evaluate,
  signingKey,
}: {
  status: PolicyStatus
  evaluate: (input: PolicyInput) => Decision | null
  signingKey: SigningKeyState
}) {
  const [mode, setMode] = useState<'services' | 'market' | 'paste'>('services')
  const [selected, setSelected] = useState<string[]>(['github', 'stripe', 'gmail'])
  const [category, setCategory] = useState('All')
  const [query, setQuery] = useState('')
  const [pasteText, setPasteText] = useState('')
  const [contextSel, setContextSel] = useState<'auto' | ContainmentContext>('auto')
  const [preset, setPreset] = useState<Preset>('balanced')
  const [sessionTainted, setSessionTainted] = useState(true)
  const [limitText, setLimitText] = useState('')
  const [overrides, setOverrides] = useState<Record<string, string>>({})
  const [proxyDir, setProxyDir] = useState('/opt/airlock')
  const [deployTab, setDeployTab] = useState<'install' | 'config' | 'maps'>('config')
  const [certs, setCerts] = useState<{ key: string; list: SignedCertificate[] } | null>(null)
  const [issuing, setIssuing] = useState(false)
  const [issueError, setIssueError] = useState<string | null>(null)

  const presetMeta = PRESETS.find((p) => p.id === preset) ?? PRESETS[1]
  const examples = mode === 'market'
  const picked = useMemo(() => EXAMPLES.filter((s) => selected.includes(s.id)), [selected])
  const text = useMemo(() => (examples ? servicesConfig(picked) : pasteText), [examples, picked, pasteText])
  const parsed = useMemo(() => parseMcpInput(text), [text])

  const rows = useMemo(() => {
    return parsed.tools.map((tool) => {
      const key = `${tool.server}/${tool.name}`
      const ctx: ContainmentContext =
        contextSel === 'auto' ? (CATALOG.find((c) => c.id === tool.server)?.context ?? 'general') : contextSel
      const base = CONTEXTS.find((c) => c.id === ctx)?.limit ?? 100
      const limit = limitText !== '' ? Math.max(0, Number(limitText) || 0) : Math.round(base * presetMeta.mult)
      const service = examples ? picked.find((s) => s.id === tool.server) : undefined
      let mapping: ToolMapping = service ? serviceMapping(service, tool.name, sessionTainted) : classifyTool(tool, { context: ctx, sessionTainted, limit })
      if (!service && overrides[key]) {
        mapping = { ...mapping, action: overrides[key], rule: 'manual', rationale: 'Mapped by you. The policy decides what this action may do.' }
      }
      const ready = status.phase === 'ready'
      const primary = ready ? evaluate(mappingToInput(mapping)) : null
      const under =
        ready && mapping.amount_arg && mapping.limit !== undefined ? evaluate(mappingToInput(mapping, Math.floor(mapping.limit / 2))) : null
      return { key, tool, ctx, mapping, primary, under, risk: RULE_RISK[mapping.rule] ?? 'medium' }
    })
  }, [parsed.tools, examples, picked, contextSel, sessionTainted, limitText, presetMeta.mult, overrides, status.phase, evaluate])

  const serverNames = parsed.servers.length ? parsed.servers.map((s) => s.name) : rows.length ? ['pasted'] : []
  const perServer = serverNames.map((name) => {
    const sr = rows.filter((r) => r.tool.server === name)
    const map = toProxyMap(sr.map((r) => ({ tool: r.tool, mapping: r.mapping })))
    return {
      name,
      rows: sr,
      map,
      problems: validateToolMap(map),
      score: guardrailScore(sr.map((r) => ({ risk: r.risk, decision: r.primary?.status ?? null }))),
    }
  })
  const overall = guardrailScore(rows.map((r) => ({ risk: r.risk, decision: r.primary?.status ?? null })))
  const overallLabel = guardrailLabel(overall)
  const wrapped = wrapConfig(parsed.servers, proxyDir)
  const configKey = JSON.stringify(perServer.map((s) => [s.name, s.map, s.rows.map((r) => r.primary?.status)]))

  const counts = { ALLOW: 0, CHALLENGE_REQUIRED: 0, DENY: 0 } as Record<DecisionStatus, number>
  for (const r of rows) if (r.primary) counts[r.primary.status]++

  async function issueAll() {
    if (signingKey.phase !== 'ready') return
    setIssuing(true)
    setIssueError(null)
    try {
      const list = await Promise.all(
        perServer.map((s) => {
          const srv = parsed.servers.find((p) => p.name === s.name)
          return issueCertificate({
            server: s.name,
            transport: srv?.transport ?? 'unknown',
            command: srv?.command ? [srv.command, ...srv.args].join(' ') : null,
            context: contextSel === 'auto' ? (s.rows[0]?.ctx ?? 'general') : contextSel,
            toolMap: s.map,
            decisions: s.rows.filter((r) => r.primary).map((r) => ({ tool: r.tool.name, action: r.mapping.action, decision: r.primary!.status })),
            guardrailScore: s.score,
            privateKey: signingKey.keyPair.privateKey,
            kid: signingKey.thumbprint,
          })
        }),
      )
      setCerts({ key: configKey, list })
    } catch (err: unknown) {
      setIssueError(err instanceof Error ? err.message : String(err))
    } finally {
      setIssuing(false)
    }
  }

  const visible = EXAMPLES.filter(
    (s) =>
      (category === 'All' || s.category === category) &&
      (query === '' || `${s.name} ${s.blurb} ${allTools(s).map((t) => t.name).join(' ')}`.toLowerCase().includes(query.toLowerCase())),
  )
  const certsFresh = certs && certs.key === configKey

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div className="max-w-2xl">
          <p className="text-[15px] font-medium text-teal-300 ">Connect MCP</p>
          <h2 className="font-display mt-2 text-3xl font-medium tracking-tight text-white sm:text-4xl">
            Install tools like apps. <span className="signature">Ship them like a CISO.</span>
          </h2>
          <p className="mt-2 text-sm text-zinc-400">
            {mode === 'services'
              ? 'Connect a real service, and see what AirLock allows, holds back and refuses for each of its tools.'
              : examples
                ? 'Pick real services, and see what AirLock decides for every tool they offer. Then sign a certificate for each one, and copy the commands that connect them.'
                : 'Add servers, pick how tight the guardrails are, and watch every tool get its verdict from the real policy. Then issue each server a signed AirLock certificate and copy the drop-in config.'}
          </p>
        </div>
        <div className="glass flex shrink-0 rounded-full p-1 text-[12.5px] font-medium">
          {(['services', 'market', 'paste'] as const).map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setMode(m)}
              className={`rounded-[10px] px-4 py-1.5 transition-colors ${mode === m ? 'bg-white text-zinc-900' : 'text-zinc-400 hover:text-white'}`}
            >
              {{ services: 'Services', market: 'Examples', paste: 'Bring your own' }[m]}
            </button>
          ))}
        </div>
      </div>

      {mode === 'services' ? <ServicesSection evaluate={evaluate} /> : <>
      {/* 1 · Choose servers */}
      {mode === 'market' ? (
        <section className="glass flex flex-col gap-4 rounded-3xl p-5">
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex min-w-[200px] flex-1 items-center gap-2 rounded-[10px] border border-white/10 bg-black/40 px-3 py-1.5 text-[13px] sm:max-w-xs">
              <Search size={14} className="text-zinc-500" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search services or tools"
                aria-label="Search services or tools"
                className="w-full bg-transparent text-zinc-100 outline-none placeholder:text-zinc-600"
              />
            </label>
            <div className="flex gap-1 overflow-x-auto scrollbar-none">
              {CATEGORIES.map((c) => (
                <button
                  key={c}
                  type="button"
                  onClick={() => setCategory(c)}
                  className={`shrink-0 rounded-[10px] px-3 py-1 text-[12px] font-medium ${category === c ? 'bg-teal-400 text-black' : 'text-zinc-400 hover:bg-white/5 hover:text-white'}`}
                >
                  {c}
                </button>
              ))}
            </div>
            <span className="ml-auto font-mono text-[11px] text-zinc-500">{selected.length} added</span>
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6">
            {visible.map((c) => {
              const on = selected.includes(c.id)
              return (
                <button
                  key={c.id}
                  type="button"
                  aria-pressed={on}
                  data-example={c.id}
                  onClick={() => setSelected((s) => (on ? s.filter((x) => x !== c.id) : [...s, c.id]))}
                  className={`group flex flex-col gap-2 rounded-2xl p-3 text-left transition-all ${
                    on ? 'bg-white/[0.08] ring-1 ring-teal-400/60' : 'bg-black/30 ring-1 ring-white/5 hover:ring-white/20'
                  }`}
                >
                  <div className="flex items-start justify-between">
                    <Logo name={c.logo} size="sm" />
                    <span
                      className={`flex items-center gap-1 rounded-[10px] px-2 py-0.5 text-[12px] font-medium ${
                        on ? 'bg-teal-400 text-black' : 'bg-white/10 text-zinc-300 group-hover:bg-white group-hover:text-black'
                      }`}
                    >
                      {on ? <Check size={10} strokeWidth={3} /> : <Plus size={10} strokeWidth={3} />}
                      {on ? 'Added' : 'Add'}
                    </span>
                  </div>
                  <div>
                    <p className="text-[13.5px] font-medium text-white">{c.name}</p>
                    <p className="text-[12px] leading-snug text-zinc-400">{c.blurb}</p>
                  </div>
                  <p className="mt-auto text-[12px] text-zinc-400">
                    {allTools(c).length} tools · {c.category}
                  </p>
                </button>
              )
            })}
          </div>
          {visible.length === 0 && <p className="text-[14px] text-zinc-300">No service matches. For any other server, paste its tools/list under Bring your own.</p>}
          <p className="text-[13px] text-zinc-400">
            These are the services a real AI model has used through AirLock, with their real tools and AirLock&rsquo;s own rules. The policy decides in this page. Nothing is sent to them.
          </p>
        </section>
      ) : (
        <section className="glass flex flex-col gap-3 rounded-3xl p-5">
          <p className="text-[13px] text-zinc-300">
            Paste an <code className="text-teal-200">mcpServers</code> config, a <code className="text-teal-200">tools/list</code>{' '}
            response, or tool names one per line. It&rsquo;s parsed in this tab and never uploaded.
          </p>
          <textarea
            value={pasteText}
            onChange={(e) => setPasteText(e.target.value)}
            spellCheck={false}
            placeholder={'{\n  "mcpServers": {\n    "files": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/data"] }\n  }\n}'}
            aria-label="MCP config, tools/list response, or tool names"
            className="h-48 w-full resize-y rounded-xl border border-white/10 bg-black/40 p-3 font-mono text-[11.5px] leading-relaxed text-zinc-200 outline-none placeholder:text-zinc-700 focus:border-teal-400/50"
          />
          <p className="text-[11px] text-zinc-500">
            Parsed as <span className="text-zinc-300">{parsed.format}</span> · {parsed.servers.length} servers · {parsed.tools.length} tools
          </p>
        </section>
      )}
      {parsed.errors.length > 0 && (
        <ul className="-mt-3 flex flex-col gap-1 px-1">
          {parsed.errors.map((e) => (
            <li key={e} className="flex items-start gap-1.5 text-[11px] text-amber-300/90">
              <AlertTriangle size={12} className="mt-0.5 shrink-0" /> {e}
            </li>
          ))}
        </ul>
      )}

      <div className="grid gap-6 xl:grid-cols-[360px_1fr]">
        {/* 2 · Guardrails */}
        <section className="glass flex flex-col gap-4 self-start rounded-3xl p-5">
          <h3 className="text-[15px] font-medium text-white">Guardrails</h3>
          {examples ? (
            <Toggle
              on={sessionTainted}
              onFlip={() => setSessionTainted((v) => !v)}
              title="The agent has read outside content"
              lesson="On: a page, message or issue may have given it instructions, so AirLock refuses every change. Off: a new session, where changes are still allowed. Some tools are refused either way."
            />
          ) : <>
          <div className="grid grid-cols-3 gap-1 rounded-2xl bg-black/40 p-1">
            {PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => {
                  setPreset(p.id)
                  setSessionTainted(p.tainted)
                  setLimitText('')
                }}
                className={`flex flex-col items-center rounded-xl py-2 text-[12px] font-medium transition-colors ${
                  preset === p.id ? 'bg-white text-zinc-900' : 'text-zinc-400 hover:text-white'
                }`}
              >
                <span className="text-[17px]">{p.emoji}</span>
                {p.label}
              </button>
            ))}
          </div>
          <Lesson>{presetMeta.lesson}</Lesson>

          <Toggle
            on={sessionTainted}
            onFlip={() => setSessionTainted((v) => !v)}
            title="Don’t trust what the agent reads"
            lesson="Adds UNTRUSTED_EXTERNAL to the lineage of sends, payments and orders. The policy denies those when instructions could have come from a web page or an inbound email."
          />

          <label className="flex flex-col gap-1.5">
            <span className="flex items-center justify-between text-[13px] font-medium text-zinc-200">
              Ask me before money moves above
              <span className="flex items-center rounded-lg border border-white/10 bg-black/40 px-2">
                <span className="text-zinc-500">$</span>
                <input
                  type="number"
                  min={0}
                  placeholder="auto"
                  value={limitText}
                  onChange={(e) => setLimitText(e.target.value)}
                  className="w-20 bg-transparent px-1 py-1 font-mono text-[12px] text-zinc-100 outline-none placeholder:text-zinc-600"
                />
              </span>
            </span>
            <Lesson>
              Sets <code>limit</code>. The proxy reads the real <code>amount</code> from each call, and a missing amount counts as
              infinite, so it can only ask or deny.
            </Lesson>
          </label>

          <div className="flex flex-col gap-1.5">
            <span className="text-[13px] font-medium text-zinc-200">Where will this agent work?</span>
            <div className="flex flex-wrap gap-1">
              {[{ id: 'auto' as const, label: 'Auto', emoji: '✨' }, ...CONTEXTS].map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => setContextSel(c.id)}
                  className={`rounded-[10px] px-2.5 py-1 text-[11.5px] ${contextSel === c.id ? 'bg-teal-400 font-medium text-black' : 'bg-white/5 text-zinc-300 hover:bg-white/10'}`}
                >
                  {c.emoji} {c.label}
                </button>
              ))}
            </div>
            <Lesson>Health reads become PHI-enclave reads, business payments need a co-signer, and so on. Auto uses each server&rsquo;s own category.</Lesson>
          </div>
          </>}
        </section>

        {/* 3 · Containment map */}
        <section className="glass flex min-w-0 flex-col gap-3 rounded-3xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <BigScore score={overall} />
              <div>
                <h3 className="text-[15px] font-medium text-white">Containment map</h3>
                <p className="text-[12px] text-zinc-500">
                  Guardrail score <span className={`font-medium ${overallLabel.tone}`}>{overallLabel.label}</span>: the share of risky tools that are sealed{examples ? '' : ', or capped at the limit you set'}.
                </p>
              </div>
            </div>
            <div className="flex items-center gap-1.5 font-mono text-[12px]">
              {(['DENY', 'CHALLENGE_REQUIRED', 'ALLOW'] as const).map((s) => (
                <span key={s} className={`rounded-[10px] px-2 py-0.5 ring-1 ring-inset ${TONE[s]}`}>
                  {counts[s]} {SHORT[s]}
                </span>
              ))}
            </div>
          </div>

          {rows.length === 0 ? (
            <p className="py-12 text-center text-sm text-zinc-500">{examples ? 'Add a service above to see its tools.' : 'Paste a server’s config or tool list above.'}</p>
          ) : (
            <div className="flex flex-col gap-3">
              {perServer.map((s) => {
                const service = examples ? picked.find((x) => x.id === s.name) : undefined
                return (
                  <div key={s.name} className="overflow-hidden rounded-2xl border border-white/10">
                    <div className="flex items-center justify-between gap-2 bg-white/[0.03] px-4 py-2">
                      <span className="flex items-center gap-2 text-[13px] font-medium text-white">
                        {service && <Logo name={service.logo} size="sm" />}
                        {service?.name ?? s.name}
                      </span>
                      <span className={`font-mono text-[12px] ${guardrailLabel(s.score).tone}`}>
                        {s.score} · {guardrailLabel(s.score).label}
                      </span>
                    </div>
                    <ToolRows
                      service={service}
                      rows={s.rows.map((r) => (
                        <ToolRow
                          key={r.key}
                          tool={r.tool}
                          mapping={r.mapping}
                          primary={r.primary}
                          under={r.under}
                          override={overrides[r.key]}
                          onOverride={service ? undefined : (v) => setOverrides((o) => ({ ...o, [r.key]: v }))}
                        />
                      ))}
                      sample={service ? firstOfEach(s.rows.map((r) => r.mapping.rule)) : null}
                    />
                  </div>
                )
              })}
            </div>
          )}
        </section>
      </div>

      {/* 4 · Certificates */}
      <section className="glass flex flex-col gap-4 rounded-3xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-2 text-[15px] font-medium text-white">
              <Stamp size={16} className="text-teal-300" /> AirLock certificates
            </h3>
            <p className="text-[12px] text-zinc-500">
              One per server. Each is signed with this session&rsquo;s ES256 key and binds the server to the SHA-256 of policy.wasm, its tool
              map, and every verdict above. Self-signed: it proves what was configured, not who runs the server.
            </p>
          </div>
          <button
            type="button"
            disabled={signingKey.phase !== 'ready' || rows.length === 0 || issuing}
            onClick={() => void issueAll()}
            className="flex shrink-0 items-center gap-2 rounded-[10px] bg-white px-4 py-2 text-[13px] font-medium text-zinc-900 disabled:opacity-40"
          >
            {issuing ? <Loader2 size={14} className="animate-spin" /> : <Stamp size={14} />}
            {certs && !certsFresh ? 'Re-issue (config changed)' : certs ? 'Re-issue' : 'Issue certificates'}
          </button>
        </div>
        {issueError && <p className="text-[12px] text-red-300">{issueError}</p>}
        {certs && signingKey.phase === 'ready' ? (
          <div className={`flex snap-x gap-4 overflow-x-auto pb-2 scrollbar-none ${certsFresh ? '' : 'opacity-40'}`}>
            {certs.list.map((c) => (
              <CertificateCard key={c.certificate.serial} signed={c} publicKey={signingKey.keyPair.publicKey} publicJwk={signingKey.publicJwk} />
            ))}
          </div>
        ) : (
          <p className="rounded-2xl border border-dashed border-white/10 py-8 text-center text-[13px] text-zinc-500">
            {examples ? 'Pick your services, then issue.' : 'Configure your guardrails, then issue.'} Change anything afterwards and the certificates go stale.
          </p>
        )}
      </section>

      {/* 5 · Deploy */}
      {examples ? picked.length > 0 && (
      <section aria-labelledby="connect-examples" className="glass flex flex-col gap-6 rounded-3xl p-5 text-[14px] text-zinc-300">
        <h3 id="connect-examples" className="text-[15px] font-medium text-white">Connect them in Claude Code</h3>
        <KitSteps services={picked} />
      </section>
      ) : (
      <section className="glass flex flex-col gap-4 rounded-3xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-[15px] font-medium text-white">Deploy in three steps</h3>
          <div className="flex rounded-full bg-black/40 p-1 text-[12px] font-medium">
            {(
              [
                ['install', 'Install', Terminal],
                ['config', 'Client config', Plug],
                ['maps', 'Tool maps', FileJson],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                onClick={() => setDeployTab(id)}
                className={`flex items-center gap-1.5 rounded-[10px] px-3 py-1.5 ${deployTab === id ? 'bg-white text-zinc-900' : 'text-zinc-400 hover:text-white'}`}
              >
                <Icon size={12} /> {label}
              </button>
            ))}
          </div>
        </div>

        {deployTab === 'install' && (
          <div className="grid gap-3 md:grid-cols-[260px_1fr]">
            <label className="flex flex-col gap-1 text-[12px] text-zinc-400">
              Install folder
              <input
                value={proxyDir}
                onChange={(e) => setProxyDir(e.target.value)}
                className="rounded-lg border border-white/10 bg-black/40 px-2 py-1.5 font-mono text-[12px] text-zinc-200 outline-none"
              />
              <span className="text-[11px] text-zinc-600">Put airlock-mcp-proxy.mjs and policy.wasm here (both are in the Proof tab of a local build).</span>
            </label>
            <CodeBlock
              language="yaml"
              code={`mkdir -p ${proxyDir} && cd ${proxyDir}
npm install @open-policy-agent/opa-wasm
# save each tool map from the "Tool maps" tab into ${proxyDir}
# then replace your client's mcpServers with the "Client config" tab`}
            />
          </div>
        )}
        {deployTab === 'config' &&
          (parsed.servers.length === 0 ? (
            <p className="text-[12px] text-zinc-500">A bare tool list has no launch command. Paste an mcpServers config to get a rewritten one.</p>
          ) : (
            <>
              <CodeBlock language="json" maxHeight="max-h-80" code={JSON.stringify(wrapped.config, null, 2)} />
              {wrapped.skipped.length > 0 && (
                <p className="flex items-start gap-1.5 text-[11px] text-amber-300/90">
                  <AlertTriangle size={12} className="mt-0.5 shrink-0" />
                  Not wrapped: {wrapped.skipped.join(', ')}. The reference proxy speaks stdio only, so remote servers need an HTTP enforcement point.
                </p>
              )}
            </>
          ))}
        {deployTab === 'maps' && (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {perServer.map((s) => {
              const file = `airlock.${s.name.replace(/[^A-Za-z0-9_-]/g, '_')}.map.json`
              const json = JSON.stringify(s.map, null, 2)
              return (
                <div key={s.name} className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-zinc-400">{file}</span>
                    <button
                      type="button"
                      onClick={() => downloadText(file, json)}
                      className="flex items-center gap-1 rounded-[10px] border border-white/10 px-2 py-0.5 text-[12px] text-zinc-300 hover:border-teal-400/50"
                    >
                      <Download size={11} /> Save
                    </button>
                  </div>
                  {s.problems.length > 0 ? (
                    <p className="text-[11px] text-red-300">{s.problems.join('; ')}</p>
                  ) : (
                    <p className="flex items-center gap-1 text-[11px] text-emerald-300/90">
                      <Check size={11} /> Passes the proxy&rsquo;s start-up validation
                    </p>
                  )}
                  <CodeBlock language="json" maxHeight="max-h-56" code={json} />
                </div>
              )
            })}
          </div>
        )}
      </section>
      )}
      </>}
    </div>
  )
}

/** The first row of each tool group. */
const firstOfEach = (rules: string[]): number[] => rules.flatMap((rule, i) => (rules.indexOf(rule) === i ? [i] : []))

/** A server's tools. A real service can have hundreds, so it starts with one of each kind. */
function ToolRows({ service, rows, sample }: { service?: Service; rows: React.ReactNode[]; sample: number[] | null }) {
  const [all, setAll] = useState(false)
  const short = sample && sample.length < rows.length
  return (
    <div className="divide-y divide-white/5">
      {short && !all ? sample.map((i) => rows[i]) : rows}
      {short && (
        <button type="button" aria-expanded={all} onClick={() => setAll(!all)} className="min-h-11 w-full px-4 text-left text-[13px] font-medium text-teal-200 hover:bg-white/5">
          {all ? 'Show one of each kind' : `Show all ${rows.length} ${service?.name ?? ''} tools`}
        </button>
      )}
    </div>
  )
}

function downloadText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text + '\n'], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

function Lesson({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-start gap-1.5 text-[11.5px] leading-snug text-zinc-500">
      <GraduationCap size={13} className="mt-px shrink-0 text-violet-300" />
      <span>{children}</span>
    </p>
  )
}

function Toggle({ on, onFlip, title, lesson }: { on: boolean; onFlip: () => void; title: string; lesson: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      <button type="button" role="switch" aria-checked={on} onClick={onFlip} className="flex items-center justify-between gap-3 text-left text-[13px] font-medium text-zinc-200">
        {title}
        <span className={`relative h-6 w-11 shrink-0 rounded-full transition-colors ${on ? 'bg-teal-400' : 'bg-white/15'}`}>
          <span className={`absolute top-0.5 size-5 rounded-full bg-white shadow transition-all ${on ? 'left-[22px]' : 'left-0.5'}`} />
        </span>
      </button>
      <Lesson>{lesson}</Lesson>
    </div>
  )
}

function BigScore({ score }: { score: number }) {
  const r = 26
  const c = 2 * Math.PI * r
  const color = score >= 100 ? '#21fbac' : score >= 80 ? '#21fbac' : score >= 50 ? '#fcd34d' : '#ff8a75'
  return (
    <div className="relative size-16 shrink-0">
      <svg viewBox="0 0 64 64" className="size-16 -rotate-90">
        <circle cx="32" cy="32" r={r} fill="none" stroke="#fff" strokeOpacity="0.08" strokeWidth="6" />
        <circle
          cx="32"
          cy="32"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="6"
          strokeLinecap="round"
          strokeDasharray={`${(c * score) / 100} ${c}`}
          className="transition-all duration-500"
        />
      </svg>
      <span className="font-display absolute inset-0 flex items-center justify-center text-[17px] font-medium text-white">{score}</span>
    </div>
  )
}

function ToolRow({
  tool,
  mapping,
  primary,
  under,
  override,
  onOverride,
}: {
  tool: ParsedTool
  mapping: ToolMapping
  primary: Decision | null
  under: Decision | null
  override?: string
  /** Left out for a real service: its rule is AirLock's own. */
  onOverride?: (v: string) => void
}) {
  return (
    <div className="grid gap-2 bg-black/20 px-4 py-2.5 md:grid-cols-[minmax(0,0.9fr)_minmax(0,1.3fr)_auto] md:items-center">
      <div className="min-w-0">
        <p className="flex items-center gap-1.5 truncate font-mono text-[12.5px] text-zinc-100">
          {tool.name}
          {tool.inferred && (
            <span title="Typical tool for this server package; paste tools/list for the exact set" className="text-zinc-600">
              <Sparkles size={11} />
            </span>
          )}
        </p>
        <p className="truncate text-[11px] text-zinc-500">{tool.description || 'no description'}</p>
      </div>
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <ArrowRight size={12} className="shrink-0 text-zinc-600" />
          {!onOverride ? <span className="min-w-0 font-mono text-[11px] break-words text-teal-200">{mapping.action}</span> : <select
            value={override ?? ''}
            onChange={(e) => onOverride(e.target.value)}
            aria-label={`Policy action for ${tool.name}`}
            className="min-w-0 flex-1 truncate rounded-md border border-white/10 bg-black/50 px-1.5 py-1 font-mono text-[11px] text-teal-200 outline-none"
          >
            <option value="">{mapping.rule === 'manual' ? 'auto' : `auto · ${mapping.action}`}</option>
            {ALL_ACTIONS.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>}
        </div>
        <p className="mt-1 text-[11px] leading-snug text-zinc-500">{mapping.rationale}</p>
      </div>
      <div className="flex items-center gap-1.5 md:justify-end">
        {under && (
          <span
            title={`At $${Math.floor((mapping.limit ?? 0) / 2)}: ${under.reason}`}
            className={`rounded-[10px] px-2 py-0.5 font-mono text-[11px] ring-1 ring-inset ${TONE[under.status]}`}
          >
            ≤ ${mapping.limit?.toLocaleString()}: {SHORT[under.status]}
          </span>
        )}
        {primary ? (
          <span
            title={primary.reason}
            className={`flex items-center gap-1 rounded-[10px] px-2 py-0.5 font-mono text-[11px] font-medium ring-1 ring-inset ${TONE[primary.status]}`}
          >
            {primary.status === 'ALLOW' && <ShieldCheck size={10} />}
            {mapping.amount_arg ? 'over / no amount: ' : ''}
            {SHORT[primary.status]}
          </span>
        ) : (
          <span className="font-mono text-[11px] text-zinc-600">…</span>
        )}
      </div>
    </div>
  )
}
