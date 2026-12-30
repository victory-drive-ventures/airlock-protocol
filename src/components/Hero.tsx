// SPDX-License-Identifier: Apache-2.0
import { Fingerprint, Plug, Radio, ScrollText, ShieldCheck, Zap } from 'lucide-react'
import { AGENTS } from '../lib/agents'
import { AgentIcon } from './AgentIcon'
import { HeroProof } from './HeroProof'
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
  onPhone,
}: {
  status: PolicyStatus
  actionCount: number
  sealed: number
  onConnect: (tool?: string) => void
  onExplore: () => void
  onPhone: () => void
}) {
  return (
    <section className="flex flex-col items-center gap-12 pt-14 pb-6 text-center sm:pt-20 lg:pt-10">
      <div className="grid w-full items-center gap-10 lg:grid-cols-[minmax(0,1fr)_minmax(0,31rem)] lg:text-left">
        <div className="flex min-w-0 flex-col items-center gap-6 lg:items-start">
          <p className="text-[15px] font-medium text-mint">Guardrails and receipts for AI coding agents</p>

          <h1 className="font-display text-[clamp(2.5rem,min(12vw,1.5rem+4.6vw),5.5rem)] lg:text-[clamp(3.25rem,5.4vw,5rem)] leading-none font-medium tracking-[-0.035em] text-balance text-white">
            Check what your coding agents do <em className="signature block">before they do it.</em>
          </h1>

          <p className="max-w-2xl text-[18px] leading-snug text-balance text-zinc-300 sm:text-[21px]">
            AirLock asks a policy on your computer before your agent runs a tool. Once the agent has read a web page, commands
            and edits wait for you. You get a signed record of each decision.
          </p>
          <p className="max-w-2xl text-[15px] leading-snug text-balance text-zinc-300">
            <strong className="font-medium text-white">A guardrail, not a sandbox.</strong> AirLock decides, and your agent&rsquo;s own
            software enforces the answer.{' '}
            <a href="https://github.com/victory-drive-ventures/airlock-protocol" className="text-white underline underline-offset-4 hover:text-mint">
              Read the source on GitHub
            </a>
          </p>

          <div className="flex flex-wrap items-center justify-center gap-3 pt-2 lg:justify-start">
            <button
              type="button"
              onClick={() => onConnect()}
              className="flex items-center gap-2 rounded-[10px] bg-white px-6 py-4 text-[15px] leading-tight font-medium text-black transition-colors hover:bg-mint"
            >
              <Plug size={16} /> Connect your agent
            </button>
            <button
              type="button"
              onClick={onExplore}
              className="rounded-[10px] px-6 py-4 text-[15px] leading-tight font-medium text-white ring-1 ring-white/40 transition-shadow ring-inset hover:ring-white"
            >
              Watch it contain an agent
            </button>
          </div>
          <button type="button" onClick={onPhone} className="text-[15px] leading-snug text-white underline underline-offset-4 hover:text-mint">
            New: answer your agent from your phone
          </button>
        </div>
        <HeroProof />
      </div>

      <div role="group" aria-label="Set up AirLock in your agent" className="flex flex-wrap items-center justify-center gap-2 pt-2">
        <p className="w-full pb-1 text-[14px] text-zinc-300">Works with the command-line agent you already use, on Windows and Ubuntu</p>
        {AGENTS.map((a) => (
          <button
            key={a.id}
            type="button"
            onClick={() => onConnect(a.id)}
            className="flex items-center gap-2 rounded-[10px] bg-zinc-800 px-3.5 py-2.5 text-[14px] font-medium text-white transition-colors hover:bg-mint hover:text-forest"
          >
            <AgentIcon agent={a} size={18} /> {a.name}
          </button>
        ))}
        <p className="w-full pt-1 text-[14px] text-zinc-300">On Mac: Claude Code, Codex and Copilot CLI passed our tests with a stand-in model. Copilot CLI doesn’t start on Intel Macs.</p>
      </div>

      <dl className="grid w-full grid-cols-1 gap-3 text-left min-[420px]:grid-cols-2 lg:grid-cols-4">
        <Stat
          tone="bg-butter text-bark"
          label="Decision latency"
          value={status.phase === 'ready' ? `${status.benchmarkLatencyUs}µs` : status.phase === 'error' ? 'error' : '…'}
          hint="Measured live in this tab"
        />
        <Stat tone="bg-mint text-forest" label="Capabilities governed" value={String(actionCount)} hint="Unknown actions are denied" />
        <Stat tone="bg-white text-black" label="Receipts sealed" value={String(sealed)} hint="Hash-chained on this device" />
        <Stat tone="bg-haze text-navy" label="Server compute" value="$0" hint="Runs in your process" />
      </dl>
    </section>
  )
}

function Stat({ tone, label, value, hint }: { tone: string; label: string; value: string; hint: string }) {
  return (
    <div className={`flex min-h-44 flex-col rounded-[10px] p-5 ${tone}`}>
      <dt className="text-[15px] font-medium">{label}</dt>
      <dd className="mt-auto text-[44px] leading-none font-medium tracking-[-0.04em] tabular-nums">{value}</dd>
      <dd className="mt-2 text-[13px] font-medium">{hint}</dd>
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
      <svg viewBox="0 0 520 420" className="relative h-full w-full" role="img" aria-label="Agent requests flowing through the AirLock to MCP tools">
        {/* lanes */}
        <path d={passPath} fill="none" stroke="#ffffff" strokeOpacity="0.3" strokeWidth="2" />
        <path d={passPath2} fill="none" stroke="#ffffff" strokeOpacity="0.3" strokeWidth="2" />
        <path d="M480 210 L 380 210" fill="none" stroke="#ffffff" strokeOpacity="0.3" strokeWidth="2" />

        {/* agent node */}
        <g>
          <circle cx="40" cy="210" r="26" fill="#0b1512" stroke="#ffffff" strokeOpacity="0.15" />
          <circle cx="40" cy="210" r="8" fill="#fbfbf6" />
          <text x="40" y="256" textAnchor="middle" fontSize="12" fill="#c3cfca" fontFamily="ui-monospace, Consolas, monospace">Agent</text>
        </g>

        {/* tool nodes */}
        {[
          { y: 150, label: 'payments' },
          { y: 210, label: 'files' },
          { y: 270, label: 'email' },
        ].map((t) => (
          <g key={t.label}>
            <rect x="472" y={t.y - 16} width="40" height="32" rx="9" fill="#0b1512" stroke="#21fbac" strokeOpacity="0.35" />
            <text x="492" y={t.y + 4} textAnchor="middle" fontSize="10.5" fill="#b7f3d8" fontFamily="ui-monospace, Consolas, monospace">MCP</text>
            <text x="492" y={t.y + 30} textAnchor="middle" fontSize="10.5" fill="#8a9c95" fontFamily="ui-monospace, Consolas, monospace">{t.label}</text>
          </g>
        ))}

        {/* airlock chamber */}
        <g transform="translate(260 210)">
          <circle r="100" fill="#14211d" stroke="#fbfbf6" strokeWidth="1.5" />
          {/* outer and inner doors */}
          <rect x="-34" y="-62" width="8" height="124" rx="4" fill="#ff8a75" fillOpacity="0.85" />
          <rect x="26" y="-62" width="8" height="124" rx="4" fill="#21fbac" fillOpacity="0.9">
            <animate attributeName="height" values="124;0;0;124" keyTimes="0;0.15;0.55;0.7" dur="3.6s" repeatCount="indefinite" />
            <animate attributeName="y" values="-62;0;0;-62" keyTimes="0;0.15;0.55;0.7" dur="3.6s" repeatCount="indefinite" />
          </rect>
          <text y="126" textAnchor="middle" fontSize="17" fontWeight="700" fill="#fbfbf6" fontFamily="Inter Tight">AirLock</text>
          <text y="144" textAnchor="middle" fontSize="11" fill="#b7f3d8" fontFamily="ui-monospace, Consolas, monospace">policy.wasm · ES256</text>
        </g>

        {/* allowed packets */}
        {[0, 1.2, 2.4].map((delay, i) => (
          <circle key={`p${i}`} r="5" fill="#21fbac">
            <animateMotion dur="3.6s" begin={`${delay}s`} repeatCount="indefinite" path={i === 1 ? passPath2 : passPath} />
            <animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.1;0.85;1" dur="3.6s" begin={`${delay}s`} repeatCount="indefinite" />
          </circle>
        ))}
        {/* blocked packets */}
        {[0.6, 2.0].map((delay, i) => (
          <circle key={`b${i}`} r="5" fill="#ff8a75">
            <animateMotion dur="1.8s" begin={`${delay}s`} repeatCount="indefinite" path={blockPath} />
            <animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.1;0.8;1" dur="1.8s" begin={`${delay}s`} repeatCount="indefinite" />
            <animate attributeName="r" values="5;5;9;0" keyTimes="0;0.8;0.9;1" dur="1.8s" begin={`${delay}s`} repeatCount="indefinite" />
          </circle>
        ))}
      </svg>

      <div className="glass absolute top-[6%] left-[2%] flex items-center gap-2 rounded-xl px-3 py-2 text-[11px] text-zinc-300">
        <Zap size={13} className="text-red-400" /> injected “send funds” instruction · <span className="font-medium text-red-300">sealed</span>
      </div>
      <div className="glass absolute right-[0%] bottom-[4%] flex items-center gap-2 rounded-xl px-3 py-2 text-[11px] text-zinc-300">
        <ShieldCheck size={13} className="text-teal-300" /> read_file · <span className="font-medium text-teal-200">cleared · receipt signed</span>
      </div>
    </div>
  )
}

/** The CISO-level framing: the problem, and the TLS analogy that explains the fix. */
export function Story() {
  return (
    <section className="flex flex-col gap-10">
      <div className="grid items-center gap-8 lg:grid-cols-2">
      <h2 className="font-display text-[clamp(2.5rem,1.6rem+4vw,5rem)] leading-[0.95] font-medium tracking-[-0.035em] text-balance text-white">
        Nothing runs <em className="signature">on trust alone.</em>
      </h2>
      <AirlockVisual />
      </div>
      <div className="grid gap-3 md:grid-cols-3">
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
            d: 'When a regulator, customer or board asks why an agent acted, logs can be edited without a trace. Once AirLock has signed its record, a change shows. With agent hooks that happens when the turn ends; until then, a program on your computer could still change it.',
          },
        ].map((c) => (
          <div key={c.t} className="flex flex-col gap-3 rounded-[10px] bg-mint-pale p-7 text-forest">
            <c.icon size={20} />
            <p className="text-[15px] font-medium">{c.k}</p>
            <h3 className="text-[28px] leading-[1.05] font-medium tracking-[-0.035em] text-balance">{c.t}</h3>
            <p className="text-[16px] leading-snug">{c.d}</p>
          </div>
        ))}
      </div>

      <div className="overflow-hidden rounded-[10px] bg-butter text-bark">
        <div className="grid lg:grid-cols-[1fr_1.4fr]">
          <div className="flex flex-col justify-center gap-4 p-8 sm:p-10">
            <p className="text-[15px] font-medium ">Why “TLS for MCP”</p>
            <h2 className="font-display text-4xl leading-none font-medium tracking-[-0.035em] text-balance sm:text-5xl">
              The web got a padlock.
              <br />
              <span className="signature">Agents get an airlock.</span>
            </h2>
            <p className="text-[14px] leading-relaxed ">
              TLS made it safe to send a card number to a website by putting a handshake, certificates and a padlock
              between you and the server. AirLock puts the same kind of layer between an agent and its tools. The
              difference is that it governs <em className="not-italic underline decoration-1 underline-offset-4">actions</em>, not bytes.
            </p>
            <div className="flex flex-col gap-2 pt-2 text-[13px]">
              {[
                ['1', 'Intercept', 'A hook in your agent, or a proxy in front of an MCP server, asks AirLock before a tool runs.'],
                ['2', 'Decide', 'policy.wasm returns allow, step-up or deny in microseconds. Unknown means deny.'],
                ['3', 'Seal', 'The proxy signs each decision before it forwards the call. Agent hooks save it before the call runs, then sign when the agent’s turn ends.'],
              ].map(([n, t, d]) => (
                <div key={n} className="flex items-start gap-3">
                  <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full bg-bark font-mono text-butter text-[11px] font-medium">{n}</span>
                  <p>
                    <span className="font-medium ">{t}.</span> <span className="">{d}</span>
                  </p>
                </div>
              ))}
            </div>
          </div>
          <div className="border-t border-bark/25 lg:border-t-0 lg:border-l">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-bark/25 font-mono text-[12px] ">
                  <th className="px-6 py-4 font-normal" />
                  <th className="px-4 py-4 font-normal">TLS (the web)</th>
                  <th className="px-4 py-4 font-normal ">AirLock (agents)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-bark/25">
                {[
                  ['Handshake', 'ClientHello / ServerHello', 'Capability challenge before a privileged call'],
                  ['Identity', 'X.509 certificate', 'Attestation (SD-JWT, ZK proof, SLSA), verified upstream'],
                  ['Integrity', 'Record-layer MAC', 'Taint lineage that follows data from tool to tool'],
                  ['Proof', 'Certificate Transparency', 'ECDSA-signed receipt + hash-chained ledger'],
                  ['Failure mode', 'Connection refused', 'Default deny, fail closed, never forwarded'],
                  ['User signal', 'The padlock', 'The AirLock badge + passkey step-up'],
                ].map(([k, a, b]) => (
                  <tr key={k}>
                    <td className="px-6 py-3.5 font-mono text-[11px] ">{k}</td>
                    <td className="px-4 py-3.5 ">{a}</td>
                    <td className="px-4 py-3.5 font-medium ">{b}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="flex items-center gap-2 border-t border-bark/25 px-6 py-3 text-[11px] ">
              <Fingerprint size={12} /> An analogy, not a claim of protocol equivalence. AirLock doesn&rsquo;t replace TLS; use both.
            </p>
          </div>
        </div>
      </div>
    </section>
  )
}
