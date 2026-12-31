// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react'
import { ArrowRight, Check, Code, SquareTerminal, X } from 'lucide-react'
import { AGENTS, NPM } from '../lib/agents'
import { AgentIcon } from './AgentIcon'
import { Command } from './Command'

const SHOWN = ['claude-code', 'codex', 'copilot'].flatMap((id) => AGENTS.find((a) => a.id === id) ?? [])
const LIVE = [
  { agent: 'claude-code', project: 'web-shop', is: 'Needs you', dot: 'bg-red-300', command: 'terraform destroy' },
  { agent: 'codex', project: 'billing-api', is: 'Working for 12 min', dot: 'bg-mint', command: 'cargo test refunds' },
  { agent: 'copilot', project: 'docs', is: 'Finished after 8 min', dot: 'ring-2 ring-mint ring-inset', command: 'npm run build' },
]
const RECEIPTS = [
  { time: '9:14 AM', what: 'Run a command, change a file or deploy', agent: 'claude-code', ok: false },
  { time: '9:13 AM', what: 'Read or look up something locally', agent: 'copilot', ok: true },
  { time: '9:12 AM', what: 'Run a command, change a file or deploy', agent: 'codex', ok: true },
  { time: '9:09 AM', what: 'Read outside content', agent: 'claude-code', ok: true },
]
/** Before a release, someone tries each of these: README, "In your editor". */
const PLACES = [
  { name: 'Terminal', Icon: SquareTerminal, with: 'Claude Code, Codex, Copilot CLI and three more' },
  { name: 'VS Code', Icon: Code, with: 'Copilot in the chat, the Claude Code extension, and Claude Code, Codex and Copilot CLI in its Terminal' },
  { name: 'IntelliJ IDEA', Icon: Code, with: 'Codex as its agent, and Claude Code, Codex and Copilot CLI in its Terminal' },
]
const nameOf = (id: string): string => SHOWN.find((a) => a.id === id)?.name ?? id

/** A drawing of what a person sees of all their agents: "Live" on the phone page, and the receipts, in their words. */
function Board() {
  const [only, setOnly] = useState<string>()
  const mine = (x: { agent: string }): boolean => !only || x.agent === only
  return (
    <figure className="min-w-0 rounded-[10px] bg-canvas p-4 text-left text-white sm:p-6">
      <div className="flex flex-wrap items-center gap-2">
        <div role="group" aria-label="Show" className="flex flex-wrap gap-2">
          {[undefined, ...SHOWN].map((a) => (
            <button key={a?.id ?? 'all'} type="button" aria-pressed={only === a?.id} onClick={() => setOnly(a?.id)} className={`flex min-h-11 items-center gap-2 rounded-[10px] px-3.5 text-[14px] font-medium ${only === a?.id ? 'bg-white text-black' : 'bg-zinc-800 text-white hover:bg-zinc-700'}`}>
              {a && <AgentIcon agent={a} size={17} />} {a?.name ?? 'All agents'}
            </button>
          ))}
        </div>
        <figcaption className="text-[13px] text-zinc-300 sm:ml-auto">Example data</figcaption>
      </div>
      <div className="mt-6 grid gap-8 lg:grid-cols-2 lg:gap-10">
        <div className="min-w-0">
          <h3 className="text-[17px] font-medium">What they do now</h3>
          <ul aria-label="What they do now" className="mt-3">
            {LIVE.filter(mine).map((a) => (
              <li key={a.agent} className="call-in border-t border-white/15 py-3.5">
                <p className="flex items-center justify-between gap-3">
                  <span className="min-w-0 text-[17px] font-medium break-words">{a.project}</span>
                  <span className="flex shrink-0 items-center gap-2 text-[14px] font-medium"><span className={`size-2.5 rounded-full ${a.dot}`} aria-hidden />{a.is}</span>
                </p>
                <p className="text-[14px] text-zinc-300">{nameOf(a.agent)}</p>
                <code className={`mt-1.5 block font-mono text-[13.5px] break-words ${a.is === 'Needs you' ? 'text-red-300' : 'text-mint'}`}>{a.command}</code>
              </li>
            ))}
          </ul>
        </div>
        <div className="min-w-0">
          <h3 className="text-[17px] font-medium">What AirLock decided</h3>
          <ul aria-label="What AirLock decided" className="mt-3">
            {RECEIPTS.filter(mine).map((r) => (
              <li key={r.time} className="call-in flex items-center gap-3 border-t border-white/15 py-3.5">
                <span className="min-w-0 flex-1">
                  <span className="block text-[15px] leading-snug font-medium">{r.what}</span>
                  <span className="text-[14px] text-zinc-300">{r.time}, {nameOf(r.agent)}</span>
                </span>
                <span className={`flex shrink-0 items-center gap-1 text-[14px] font-medium ${r.ok ? 'text-seal' : 'text-red-300'}`}>
                  {r.ok ? <Check size={15} aria-hidden /> : <X size={15} aria-hidden />} {r.ok ? 'Allowed' : 'Stopped'}
                </span>
              </li>
            ))}
          </ul>
          <p className="rounded-[10px] bg-seal px-4 py-3 text-[15px] font-medium text-forest">Verified: no changes found</p>
        </div>
      </div>
    </figure>
  )
}

/** Home page: all agents answer to one policy, and a person sees them together. */
export function ReceiptsBand({ onOpen }: { onOpen: () => void }) {
  return (
    <section aria-labelledby="receipts-band" className="flex flex-col gap-8 rounded-[10px] bg-forest p-6 text-white sm:p-10 lg:gap-10 lg:p-14">
      <div className="grid items-end gap-6 lg:grid-cols-2 lg:gap-12">
        <div>
          <p className="text-[15px] font-medium text-mint">The control plane for your coding agents</p>
          <h2 id="receipts-band" className="mt-4 font-display text-[clamp(2.75rem,1.2rem+3.6vw,4.6rem)] leading-none font-medium tracking-[-0.04em] text-balance">Every agent. <em className="signature block">One place.</em></h2>
        </div>
        <p className="max-w-xl text-[18px] leading-snug sm:text-[20px]">
          Claude Code, Codex and Copilot answer to the same policy. See their latest commands together, and every decision in one signed record.
        </p>
      </div>
      <Board />
      <div>
        <h3 id="places" className="text-[24px] leading-tight font-medium tracking-[-0.02em]">Right where you code</h3>
        <ul aria-labelledby="places" className="mt-5 grid gap-3 sm:grid-cols-3">
          {PLACES.map(({ name, Icon, with: how }) => (
            <li key={name} className="flex items-center gap-4 rounded-[10px] bg-mint p-5 text-forest">
              <Icon size={30} strokeWidth={1.75} aria-hidden className="shrink-0" />
              <span className="min-w-0">
                <span className="block text-[19px] leading-tight font-medium">{name}</span>
                <span className="mt-1 block text-[14px] leading-snug">{how}</span>
              </span>
            </li>
          ))}
        </ul>
        <p className="mt-4 text-[15px] leading-snug">Your editor uses the same AirLock as your terminal. There is nothing more to install.</p>
      </div>
      <div className="grid items-start gap-6 lg:grid-cols-2 lg:gap-12">
        <div className="flex min-w-0 flex-col gap-4">
          <Command code={`${NPM} receipts`} label="Open AirReceipts" />
          <button type="button" onClick={onOpen} className="flex items-center gap-2 self-start rounded-[10px] bg-white px-6 py-4 text-[15px] leading-tight font-medium text-black hover:bg-mint">
            See AirReceipts and shortcuts <ArrowRight size={16} aria-hidden />
          </button>
        </div>
        <p className="max-w-xl text-[14px] leading-snug text-zinc-300">
          The phone page shows both, and the command here opens your receipts on the computer. It covers the agents on your own computer, and we see none of it. Receipts never hold a command. We tried the phone page with Codex and Copilot on a simulated phone.
        </p>
      </div>
    </section>
  )
}
