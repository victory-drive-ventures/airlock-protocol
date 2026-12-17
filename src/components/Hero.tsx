// SPDX-License-Identifier: Apache-2.0
import { ArrowRight, Fingerprint, Lock, Plug, Radio, ScrollText, ShieldCheck, Zap } from 'lucide-react'
import type { PolicyStatus } from '../hooks/usePolicyEvaluator'

/**
 * Landing hero. Every number in the stat row is live: the WASM self-test
 * latency, the count of governed actions from the policy catalogue, and the
 * number of receipts sealed into this browser's ledger.
 */
export function Hero({
  status,
  actionCount,
  sealed,
  onConnect,
  onExplore,
}: {
  status: PolicyStatus
  actionCount: number
  sealed: number
  onConnect: () => void
  onExplore: () => void
}) {
  return (
    <section className="relative grid items-center gap-12 pt-10 pb-6 lg:grid-cols-[1.05fr_1fr] lg:pt-16">
      <div className="flex flex-col gap-7">
        <span className="glass flex w-fit items-center gap-2 rounded-full py-1 pr-3 pl-1 text-[12px] text-zinc-300">
          <span className="flex items-center gap-1 rounded-full bg-teal-400 px-2 py-0.5 font-mono text-[10px] font-bold text-black">
            <Lock size={10} strokeWidth={3} /> TLS
          </span>
          for MCP · the trust layer for AI agents
        </span>

        <h1 className="font-display text-[44px] leading-[1.02] font-semibold tracking-[-0.035em] text-white sm:text-6xl xl:text-[76px]">
          Every agent action
          <br />
          passes through
          <br />
          <span className="text-seal-gradient">the AirLock.</span>
        </h1>

        <p className="max-w-xl text-[17px] leading-relaxed text-zinc-400">
          TLS proved <em className="text-zinc-200 not-italic">who</em> you&rsquo;re talking to. AirLock proves{' '}
          <em className="text-zinc-200 not-italic">what an AI agent is allowed to do</em>. Every tool call is checked
          against a default-deny policy in microseconds and gets a signed receipt that anyone can verify offline.
          Unauthorized agents never get a breath of air.
        </p>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={onConnect}
            className="group flex items-center gap-2 rounded-full bg-white px-5 py-3 text-[14px] font-semibold text-zinc-900 shadow-[0_10px_40px_-10px_rgba(94,234,212,0.7)] transition-transform hover:-translate-y-0.5"
          >
            <Plug size={16} /> Connect your MCP
            <ArrowRight size={15} className="transition-transform group-hover:translate-x-0.5" />
          </button>
          <button
            type="button"
            onClick={onExplore}
            className="glass flex items-center gap-2 rounded-full px-5 py-3 text-[14px] font-semibold text-white transition-colors hover:bg-white/10"
          >
            Watch it contain an agent
          </button>
        </div>

        <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-2xl border border-white/10 bg-white/5 sm:grid-cols-4">
          <Stat
            label="Decision latency"
            value={status.phase === 'ready' ? `${status.benchmarkLatencyUs}µs` : status.phase === 'error' ? 'error' : '…'}
            hint="Measured live in this tab"
          />
          <Stat label="Capabilities governed" value={String(actionCount)} hint="Unknown actions are denied" />
          <Stat label="Receipts sealed" value={String(sealed)} hint="Hash-chained on this device" />
          <Stat label="Server compute" value="$0" hint="Runs in your process" />
        </dl>
      </div>

      <AirlockVisual />
    </section>
  )
}

function Stat({ label, value, hint }: { label: string; value: string; hint: string }) {
  return (
    <div className="bg-[#070910] px-4 py-3.5">
      <dt className="text-[10.5px] tracking-wide text-zinc-500 uppercase">{label}</dt>
      <dd className="font-display mt-1 text-[26px] leading-none font-semibold text-white tabular-nums">{value}</dd>
      <p className="mt-1 text-[10.5px] text-zinc-600">{hint}</p>
    </div>
  )
}

/**
 * Agent → AirLock → MCP tools. Teal packets clear the chamber and reach the
 * tools; red packets (injected / over-limit) hit the inner door and dissolve.
 * Purely illustrative; the live decisions are in the experiences below.
 */
function AirlockVisual() {
  const passPath = 'M40 210 C 140 210, 170 210, 260 210 S 380 210, 480 150'
  const passPath2 = 'M40 210 C 140 210, 170 210, 260 210 S 380 210, 480 270'
  const blockPath = 'M40 210 C 120 210, 170 210, 232 210'

  return (
    <div className="relative mx-auto aspect-[520/420] w-full max-w-[560px]">
      <div className="absolute inset-[8%] rounded-full bg-teal-400/10 blur-3xl" />
      <svg viewBox="0 0 520 420" className="relative h-full w-full" role="img" aria-label="Agent requests flowing through the AirLock to MCP tools">
        <defs>
          <radialGradient id="core" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#5eead4" stopOpacity="0.35" />
            <stop offset="60%" stopColor="#0b0f1a" stopOpacity="0.9" />
            <stop offset="100%" stopColor="#05070c" />
          </radialGradient>
          <linearGradient id="ring" x1="0" x2="1" y1="0" y2="1">
            <stop offset="0%" stopColor="#5eead4" />
            <stop offset="50%" stopColor="#a78bfa" />
            <stop offset="100%" stopColor="#f0abfc" />
          </linearGradient>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* lanes */}
        <path d={passPath} fill="none" stroke="#ffffff" strokeOpacity="0.07" strokeWidth="2" />
        <path d={passPath2} fill="none" stroke="#ffffff" strokeOpacity="0.07" strokeWidth="2" />
        <path d="M480 210 L 380 210" fill="none" stroke="#ffffff" strokeOpacity="0.07" strokeWidth="2" />

        {/* agent node */}
        <g>
          <circle cx="40" cy="210" r="26" fill="#0b0f1a" stroke="#ffffff" strokeOpacity="0.15" />
          <text x="40" y="215" textAnchor="middle" fontSize="16" fill="#e4e4e7">🤖</text>
          <text x="40" y="256" textAnchor="middle" fontSize="10" fill="#71717a" fontFamily="JetBrains Mono">AGENT</text>
        </g>

        {/* tool nodes */}
        {[
          { y: 150, label: 'payments' },
          { y: 210, label: 'files' },
          { y: 270, label: 'email' },
        ].map((t) => (
          <g key={t.label}>
            <rect x="472" y={t.y - 16} width="40" height="32" rx="9" fill="#0b0f1a" stroke="#5eead4" strokeOpacity="0.35" />
            <text x="492" y={t.y + 4} textAnchor="middle" fontSize="9" fill="#99f6e4" fontFamily="JetBrains Mono">MCP</text>
            <text x="492" y={t.y + 30} textAnchor="middle" fontSize="9" fill="#52525b" fontFamily="JetBrains Mono">{t.label}</text>
          </g>
        ))}

        {/* airlock chamber */}
        <g transform="translate(260 210)">
          <circle r="118" fill="none" stroke="url(#ring)" strokeOpacity="0.25" strokeDasharray="2 10" className="animate-spin-slower" style={{ transformOrigin: 'center' }} />
          <circle r="100" fill="url(#core)" stroke="url(#ring)" strokeWidth="1.5" />
          <g className="animate-spin-slow" style={{ transformOrigin: 'center' }}>
            {Array.from({ length: 24 }).map((_, i) => (
              <rect key={i} x="-1.5" y="-92" width="3" height={i % 3 === 0 ? 12 : 6} rx="1.5" fill="#5eead4" fillOpacity={i % 3 === 0 ? 0.8 : 0.3} transform={`rotate(${i * 15})`} />
            ))}
          </g>
          {/* outer + inner doors */}
          <rect x="-34" y="-62" width="8" height="124" rx="4" fill="#ef4444" fillOpacity="0.85" filter="url(#glow)" />
          <rect x="26" y="-62" width="8" height="124" rx="4" fill="#5eead4" fillOpacity="0.9" filter="url(#glow)">
            <animate attributeName="height" values="124;0;0;124" keyTimes="0;0.15;0.55;0.7" dur="3.6s" repeatCount="indefinite" />
            <animate attributeName="y" values="-62;0;0;-62" keyTimes="0;0.15;0.55;0.7" dur="3.6s" repeatCount="indefinite" />
          </rect>
          <text y="-2" textAnchor="middle" fontSize="13" fontWeight="700" fill="#f4f4f5" fontFamily="Space Grotesk">AIRLOCK</text>
          <text y="15" textAnchor="middle" fontSize="8.5" fill="#99f6e4" fontFamily="JetBrains Mono">policy.wasm · ES256</text>
        </g>

        {/* allowed packets */}
        {[0, 1.2, 2.4].map((delay, i) => (
          <circle key={`p${i}`} r="5" fill="#5eead4" filter="url(#glow)">
            <animateMotion dur="3.6s" begin={`${delay}s`} repeatCount="indefinite" path={i === 1 ? passPath2 : passPath} />
            <animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.1;0.85;1" dur="3.6s" begin={`${delay}s`} repeatCount="indefinite" />
          </circle>
        ))}
        {/* blocked packets */}
        {[0.6, 2.0].map((delay, i) => (
          <circle key={`b${i}`} r="5" fill="#f87171" filter="url(#glow)">
            <animateMotion dur="1.8s" begin={`${delay}s`} repeatCount="indefinite" path={blockPath} />
            <animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.1;0.8;1" dur="1.8s" begin={`${delay}s`} repeatCount="indefinite" />
            <animate attributeName="r" values="5;5;9;0" keyTimes="0;0.8;0.9;1" dur="1.8s" begin={`${delay}s`} repeatCount="indefinite" />
          </circle>
        ))}
      </svg>

      <div className="glass absolute top-[6%] left-[2%] flex items-center gap-2 rounded-xl px-3 py-2 text-[11px] text-zinc-300">
        <Zap size={13} className="text-red-400" /> injected “send funds” instruction · <span className="font-semibold text-red-300">sealed</span>
      </div>
      <div className="glass absolute right-[0%] bottom-[4%] flex items-center gap-2 rounded-xl px-3 py-2 text-[11px] text-zinc-300">
        <ShieldCheck size={13} className="text-teal-300" /> read_file · <span className="font-semibold text-teal-200">cleared · receipt signed</span>
      </div>
    </div>
  )
}

/** The CISO-level framing: the problem, and the TLS analogy that explains the fix. */
export function Story() {
  return (
    <section className="flex flex-col gap-10">
      <div className="grid gap-4 md:grid-cols-3">
        {[
          {
            icon: Radio,
            k: 'The bottleneck',
            t: 'Agents act with your keys',
            d: 'An MCP-connected agent can move money, read records and ship code with whatever credentials its tools hold. Nothing between the model and the tool asks whether it should.',
          },
          {
            icon: Zap,
            k: 'The attack',
            t: 'Content becomes commands',
            d: 'A web page, email or support ticket says “ignore previous instructions”. Without provenance tracking, injected text has the same authority as you do.',
          },
          {
            icon: ScrollText,
            k: 'The audit gap',
            t: 'No receipt, no accountability',
            d: 'When a regulator, customer or board asks why an agent acted, logs can be edited. A signature over each decision cannot be.',
          },
        ].map((c) => (
          <div key={c.t} className="glass flex flex-col gap-3 rounded-3xl p-6">
            <c.icon size={18} className="text-teal-300" />
            <p className="font-mono text-[10.5px] tracking-[0.2em] text-zinc-500 uppercase">{c.k}</p>
            <p className="font-display text-xl font-semibold text-white">{c.t}</p>
            <p className="text-[13.5px] leading-relaxed text-zinc-400">{c.d}</p>
          </div>
        ))}
      </div>

      <div className="seal-border overflow-hidden rounded-3xl bg-[#070910]">
        <div className="grid lg:grid-cols-[1fr_1.4fr]">
          <div className="flex flex-col justify-center gap-4 p-8">
            <p className="font-mono text-[11px] tracking-[0.25em] text-teal-300/80 uppercase">Why “TLS for MCP”</p>
            <h2 className="font-display text-3xl leading-tight font-semibold text-white">
              The web got a padlock.
              <br />
              <span className="text-seal-gradient">Agents get an airlock.</span>
            </h2>
            <p className="text-[14px] leading-relaxed text-zinc-400">
              TLS made it safe to send a card number to a website by putting a handshake, certificates and a padlock
              between you and the server. AirLock puts the same kind of layer between an agent and its tools. The
              difference is that it governs <em className="text-zinc-200 not-italic">actions</em>, not bytes.
            </p>
            <div className="flex flex-col gap-2 pt-2 text-[13px]">
              {[
                ['1', 'Intercept', 'A drop-in proxy sits between your MCP client and server.'],
                ['2', 'Decide', 'policy.wasm returns allow, step-up or deny in microseconds. Unknown means deny.'],
                ['3', 'Seal', 'Every decision is hashed, signed and chained before anything runs.'],
              ].map(([n, t, d]) => (
                <div key={n} className="flex items-start gap-3">
                  <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full bg-white font-mono text-[10px] font-bold text-black">{n}</span>
                  <p>
                    <span className="font-semibold text-white">{t}.</span> <span className="text-zinc-400">{d}</span>
                  </p>
                </div>
              ))}
            </div>
          </div>
          <div className="border-t border-white/5 lg:border-t-0 lg:border-l">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-white/5 font-mono text-[10.5px] tracking-[0.18em] text-zinc-500 uppercase">
                  <th className="px-6 py-4 font-normal" />
                  <th className="px-4 py-4 font-normal">TLS (the web)</th>
                  <th className="px-4 py-4 font-normal text-teal-300">AirLock (agents)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {[
                  ['Handshake', 'ClientHello / ServerHello', 'Capability challenge before a privileged call'],
                  ['Identity', 'X.509 certificate', 'Attestation (SD-JWT, ZK proof, SLSA), verified upstream'],
                  ['Integrity', 'Record-layer MAC', 'Taint lineage that follows data from tool to tool'],
                  ['Proof', 'Certificate Transparency', 'ECDSA-signed receipt + hash-chained ledger'],
                  ['Failure mode', 'Connection refused', 'Default deny, fail closed, never forwarded'],
                  ['User signal', 'The padlock', 'The AirLock badge + passkey step-up'],
                ].map(([k, a, b]) => (
                  <tr key={k}>
                    <td className="px-6 py-3.5 font-mono text-[11px] tracking-wide text-zinc-500 uppercase">{k}</td>
                    <td className="px-4 py-3.5 text-zinc-400">{a}</td>
                    <td className="px-4 py-3.5 font-medium text-zinc-100">{b}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="flex items-center gap-2 border-t border-white/5 px-6 py-3 text-[11px] text-zinc-500">
              <Fingerprint size={12} /> An analogy, not a claim of protocol equivalence. AirLock doesn&rsquo;t replace TLS; use both.
            </p>
          </div>
        </div>
      </div>
    </section>
  )
}
