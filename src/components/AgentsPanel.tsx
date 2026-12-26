// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from 'react'
import { Check, Copy, Mail } from 'lucide-react'
import { ACCESS_EMAIL, AGENTS, startOf, stepsOf, TEST_PROMPT, TESTED, TRADEMARKS } from '../lib/agents'
import { AgentIcon } from './AgentIcon'
import { ViewHeading } from './ViewHeading'

const REQUEST = `mailto:${ACCESS_EMAIL}?subject=${encodeURIComponent('AirLock access')}`

/** Pick a tool, copy its setup, prove that it blocks. */
export function AgentsPanel({ agentId, onSelect }: { agentId: string; onSelect: (id: string) => void }) {
  const agent = AGENTS.find((a) => a.id === agentId) ?? AGENTS[0]
  const steps = [
    ...stepsOf(agent),
    { title: `Paste this into ${agent.name} to check it`, code: TEST_PROMPT, note: 'The search should work, the command should be refused with a message that names airlock, and there should be no after.txt.' },
  ]
  const start = startOf(agent)
  // Choosing a tool moves keyboard and screen-reader focus, and the page on small screens, to its steps.
  const title = useRef<HTMLHeadingElement | null>(null)
  const chosen = useRef(false)
  useEffect(() => {
    if (chosen.current) title.current?.focus()
    chosen.current = false
  }, [agentId])

  return (
    <div className="flex flex-col gap-8">
      <ViewHeading kicker="Connect your agent" title={<>Pick your tool. <em className="signature">Copy. Check.</em></>}>
        AirLock plugs into the command-line agent you already use. It checks each tool call first, and refuses the ones your policy doesn&rsquo;t allow.
      </ViewHeading>

      <div role="group" aria-label="Your agent" className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
        {AGENTS.map((a) => (
          <button
            key={a.id}
            type="button"
            aria-pressed={a.id === agent.id}
            onClick={() => {
              if (a.id === agent.id) title.current?.focus()
              chosen.current = true
              onSelect(a.id)
            }}
            className={`flex min-h-32 flex-col justify-between gap-4 rounded-[10px] p-4 text-left transition-colors ${
              a.id === agent.id ? 'bg-mint text-forest' : 'bg-zinc-800 text-white hover:bg-zinc-700'
            }`}
          >
            <AgentIcon agent={a} size={30} />
            <span>
              <span className="block text-[16px] leading-tight font-medium">{a.name}</span>
              <span className={`text-[13px] ${a.id === agent.id ? '' : 'text-zinc-300'}`}>{a.maker}</span>
            </span>
          </button>
        ))}
      </div>

      <div className="grid items-start gap-3 lg:grid-cols-[1fr_20rem]">
        <section aria-labelledby="agent-title" className="min-w-0 rounded-[10px] bg-white p-5 text-black sm:p-8">
          <h3 id="agent-title" ref={title} tabIndex={-1} className="scroll-mt-32 focus:outline-none flex items-center gap-3 text-[28px] leading-tight font-medium tracking-[-0.03em]">
            <AgentIcon agent={agent} size={28} /> Set up {agent.name}
          </h3>
          <ol className="mt-6 flex flex-col gap-7">
            <li className="flex gap-3 sm:gap-4">
              <Num n={1} />
              <div className="min-w-0 flex-1">
                <h4 className="pt-0.5 text-[17px] font-medium">{start.title}</h4>
                <p className="mt-1 text-[14px] leading-snug text-slate-600">
                  {start.note}
                </p>
                {start.request && (
                  <a href={REQUEST} className="mt-3 inline-flex items-center gap-2 rounded-[10px] bg-forest px-4 py-3 text-[15px] font-medium text-white hover:bg-black">
                    <Mail size={16} aria-hidden /> Request access
                  </a>
                )}
              </div>
            </li>
            {steps.map((s, i) => (
              <li key={`${agent.id}-${s.title}`} className="flex gap-3 sm:gap-4">
                <Num n={i + 2} />
                <div className="min-w-0 flex-1">
                  <h4 className="pt-0.5 text-[17px] font-medium">{s.title}</h4>
                  <Command code={s.code} label={s.title} />
                  {s.note && <p className="mt-2 text-[14px] leading-snug text-slate-600">{s.note}</p>}
                </div>
              </li>
            ))}
          </ol>
          <p className="mt-7 text-[14px] text-slate-600">Commands are for PowerShell on Windows, where they were tested.</p>
        </section>

        <aside aria-label={`About ${agent.name}`} className="flex flex-col gap-3">
          <div className="rounded-[10px] bg-butter p-6 text-bark">
            <h3 className="text-[20px] leading-tight font-medium tracking-[-0.02em]">What the command does</h3>
            <p className="mt-2 text-[15px] leading-snug">It first proves that AirLock refuses an unsafe command, then connects {agent.name}. It leaves your existing settings alone.</p>
          </div>
          <dl className="flex flex-col gap-4 rounded-[10px] bg-haze p-6 text-[15px] leading-snug text-navy">
            <Fact label="Covers" value={agent.scope} />
            <Fact label="Blocks unsafe calls" value="Tested with a real model" />
            <Fact label="Check tool (MCP)" value={agent.mcp === 'tested' ? 'Tested with a real model' : 'Depends on your GitHub account'} />
            <Fact label="If the hook itself fails" value={agent.ifHookFails} />
          </dl>
        </aside>
      </div>
      <p className="max-w-3xl text-[13px] leading-snug text-zinc-400">{TESTED} {TRADEMARKS}</p>
    </div>
  )
}

function Num({ n }: { n: number }) {
  return <span aria-hidden className="flex size-7 shrink-0 items-center justify-center rounded-full bg-forest text-[13px] font-medium text-white">{n}</span>
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-[13px]">{label}</dt>
      <dd className="font-medium">{value}</dd>
    </div>
  )
}

function Command({ code, label }: { code: string; label: string }) {
  const [copied, setCopied] = useState(false)
  const block = useRef<HTMLPreElement | null>(null)
  async function copy() {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      // Clipboard refused: select the text so Ctrl+C finishes the job.
      if (block.current) window.getSelection()?.selectAllChildren(block.current)
    }
  }
  return (
    <div className="mt-2 flex flex-col rounded-[10px] bg-black text-white sm:flex-row sm:items-start">
      <pre ref={block} className="min-w-0 flex-1 p-4 font-mono text-[13px] leading-relaxed break-words whitespace-pre-wrap">{code}</pre>
      <button type="button" onClick={() => void copy()} aria-label={`Copy: ${label}`} className="m-2 flex min-h-11 shrink-0 items-center justify-center gap-1.5 self-end rounded-[8px] bg-zinc-700 px-4 text-[14px] font-medium hover:bg-forest sm:self-start">
        {copied ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
        {copied ? 'Copied' : 'Copy'}
      </button>
      <span role="status" className="sr-only">{copied ? 'Copied' : ''}</span>
    </div>
  )
}
