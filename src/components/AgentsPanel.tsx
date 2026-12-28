// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef } from 'react'
import { AGENTS, NPM, SETUP_COMMAND, startOf, stepsOf, TEST_PROMPT, TESTED, TRADEMARKS } from '../lib/agents'
import { AgentIcon } from './AgentIcon'
import { MORNING_COMMAND } from '../lib/docs'
import { Command } from './Command'
import { OptIns } from './OptIns'
import { ViewHeading } from './ViewHeading'

/** Pick a tool, copy its setup, prove that it blocks. */
export function AgentsPanel({ agentId, onSelect }: { agentId: string; onSelect: (id: string) => void }) {
  const agent = AGENTS.find((a) => a.id === agentId) ?? AGENTS[0]
  const steps = [
    ...stepsOf(agent),
    { title: `Paste this into ${agent.name} to check it`, code: TEST_PROMPT, note: 'The search should work, the command should be refused with a message that names airlock, and there should be no after.txt.' },
    { title: 'See your receipts anytime', code: `${NPM} receipts`, note: 'Opens AirReceipts in your browser: what was allowed, what was blocked and why. It stays on your computer.' },
    { title: 'Optional: get them every morning', code: MORNING_COMMAND, note: 'Run this once. The last 24 hours open at 8 AM, from your computer’s own scheduler. Add off to stop it.' },
  ]
  const start = startOf(agent)
  // Choosing a tool moves keyboard and screen-reader focus, and the page on small screens, to its steps.
  const title = useRef<HTMLHeadingElement | null>(null)
  const chosen = useRef(false)
  // A link that names a tool opens at its steps, below the ones for everyone.
  useEffect(() => {
    if (new URLSearchParams(window.location.search).has('tool')) title.current?.scrollIntoView()
  }, [])
  useEffect(() => {
    if (chosen.current) title.current?.focus()
    chosen.current = false
  }, [agentId])

  return (
    <div className="flex flex-col gap-8">
      <ViewHeading kicker="Connect your agent" title={<>One command. <em className="signature">Every agent.</em></>}>
        AirLock checks what your AI agent is about to do, and refuses what isn&rsquo;t safe. You don&rsquo;t need to know how to code, and you don&rsquo;t need an account.
      </ViewHeading>

      <QuickStart />

      <div>
        <h3 className="text-[24px] leading-tight font-medium tracking-[-0.02em]">Or pick one agent</h3>
        <p className="mt-2 max-w-2xl text-[15px] leading-snug text-zinc-300">For connecting a single tool, or a single project.</p>
      </div>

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
            className={`relative flex min-h-32 flex-col justify-between gap-4 rounded-[10px] p-4 text-left transition-colors ${
              a.id === agent.id ? 'bg-mint text-forest' : 'bg-zinc-800 text-white hover:bg-zinc-700'
            }`}
          >
            <AgentIcon agent={a} size={30} />
            <span>
              <span className="block text-[16px] leading-tight font-medium">{a.name}</span>
              <span className={`text-[13px] ${a.id === agent.id ? '' : 'text-zinc-300'}`}>{a.maker}</span>
            </span>
            {a.limited && <span className="absolute top-4 right-4 rounded-[6px] bg-butter px-2 py-1 text-[12px] leading-tight font-medium text-bark">Limited support</span>}
          </button>
        ))}
      </div>

      <div className="grid items-start gap-3 lg:grid-cols-[1fr_20rem]">
        <section aria-labelledby="agent-title" className="min-w-0 rounded-[10px] bg-white p-5 text-black sm:p-8">
          <h3 id="agent-title" ref={title} tabIndex={-1} className="scroll-mt-32 focus:outline-none flex items-center gap-3 text-[28px] leading-tight font-medium tracking-[-0.03em]">
            <AgentIcon agent={agent} size={28} /> Set up {agent.name}
          </h3>
          {agent.limited && <p className="mt-5 rounded-[10px] bg-butter p-4 text-[15px] leading-snug text-bark"><strong className="font-medium">Limited support.</strong> {agent.limited}</p>}
          <ol className="mt-6 flex flex-col gap-7">
            <li className="flex gap-3 sm:gap-4">
              <Num n={1} />
              <div className="min-w-0 flex-1">
                <h4 className="pt-0.5 text-[17px] font-medium">{start.title}</h4>
                <p className="mt-1 text-[14px] leading-snug text-slate-600">
                  {start.note}
                </p>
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
          <p className="mt-7 text-[14px] text-slate-600">On Windows, use Command Prompt. PowerShell also works, unless your computer blocks scripts.</p>
        </section>

        <aside aria-label={`About ${agent.name}`} className="flex flex-col gap-3">
          <div className="rounded-[10px] bg-butter p-6 text-bark">
            <h3 className="text-[20px] leading-tight font-medium tracking-[-0.02em]">What the command does</h3>
            <p className="mt-2 text-[15px] leading-snug">It keeps a copy of AirLock on your computer, proves that it refuses an unsafe command, then connects {agent.name}. Run it again to update.</p>
          </div>
          <dl className="flex flex-col gap-4 rounded-[10px] bg-haze p-6 text-[15px] leading-snug text-navy">
            <Fact label="Covers" value={agent.scope} />
            <Fact label="Blocks unsafe calls" value={`Tested on ${agent.testedOn ?? 'Windows and Ubuntu'} with a real model`} />
            <Fact label="Check tool (MCP)" value={agent.mcp === 'tested' ? 'Tested on Windows with a real model' : 'Depends on your GitHub account'} />
            <Fact label="If the hook itself fails" value={agent.ifHookFails} />
          </dl>
        </aside>
      </div>
      <OptIns />
      <p className="max-w-3xl text-[13px] leading-snug text-zinc-400">{TESTED} {TRADEMARKS}</p>
    </div>
  )
}

/** Written for someone who has never opened a terminal. */
function QuickStart() {
  const heading = 'pt-0.5 text-[17px] font-medium'
  const body = 'mt-1 text-[15px] leading-snug text-slate-700'
  return (
    <section aria-labelledby="quick-title" className="min-w-0 rounded-[10px] bg-white p-5 text-black sm:p-8">
      <h3 id="quick-title" className="text-[28px] leading-tight font-medium tracking-[-0.03em]">Set up AirLock</h3>
      <ol className="mt-6 flex flex-col gap-7">
        <li className="flex gap-3 sm:gap-4">
          <Num n={1} />
          <div className="min-w-0 flex-1">
            <h4 className={heading}>Install Node.js, if you don&rsquo;t have it</h4>
            <p className={body}>It&rsquo;s the free program AirLock runs on. Download it from <a className="font-medium underline underline-offset-4" href="https://nodejs.org/en/download">nodejs.org</a>, open the file, and accept the suggested choices.</p>
          </div>
        </li>
        <li className="flex gap-3 sm:gap-4">
          <Num n={2} />
          <div className="min-w-0 flex-1">
            <h4 className={heading}>Open the command window</h4>
            <ul className={`${body} flex flex-col gap-1`}>
              <li><strong>Windows:</strong> press the Windows key, type <kbd className="font-mono">cmd</kbd>, and press Enter.</li>
              <li><strong>Mac:</strong> press Command and Space, type <kbd className="font-mono">terminal</kbd>, and press Return.</li>
              <li><strong>Ubuntu:</strong> press Ctrl, Alt and T.</li>
            </ul>
          </div>
        </li>
        <li className="flex gap-3 sm:gap-4">
          <Num n={3} />
          <div className="min-w-0 flex-1">
            <h4 className={heading}>Copy this, paste it there, and press Enter</h4>
            <Command code={SETUP_COMMAND} label="Set up AirLock" />
            <p className={body}>It finds the agents on your computer and asks before it connects them. Then it tells you what to do next. In Codex, you approve AirLock once more by typing <kbd className="font-mono">/hooks</kbd>.</p>
          </div>
        </li>
        <li className="flex gap-3 sm:gap-4">
          <Num n={4} />
          <div className="min-w-0 flex-1">
            <h4 className={heading}>See it work</h4>
            <p className={body}>Start your agent and paste this. The search should work, and the command after it should be refused.</p>
            <Command code={TEST_PROMPT} label="See it work" />
          </div>
        </li>
      </ol>
      <div className="mt-7 grid gap-x-6 gap-y-4 border-t border-slate-200 pt-6 md:grid-cols-2">
        <div className="min-w-0"><h4 className="text-[15px] font-medium">Is it on?</h4><Command code={`${SETUP_COMMAND} --check`} label="Is it on?" /></div>
        <div className="min-w-0"><h4 className="text-[15px] font-medium">Take it off again</h4><Command code={`${SETUP_COMMAND} --remove`} label="Take it off again" /></div>
      </div>
    </section>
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
