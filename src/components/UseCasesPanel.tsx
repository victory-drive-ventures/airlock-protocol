// SPDX-License-Identifier: Apache-2.0
import { ArrowRight, Bot, CreditCard, FileCheck2, Globe, PlugZap, Users, type LucideIcon } from 'lucide-react'
import { ViewHeading } from './ViewHeading'

export type UseCaseTarget = 'agents' | 'receipts' | 'connect' | 'lab' | 'proof' | 'experiences'

interface UseCase {
  icon: LucideIcon
  who: string
  title: string
  body: string
  result: [string, 'Allowed' | 'Refused' | 'Needs you' | 'Signed'][]
  cta: string
  target: UseCaseTarget
}

// Each row describes what the shipped policy does; nothing here is a customer result.
const USE_CASES: UseCase[] = [
  { icon: Globe, who: 'Developers', title: 'Let a coding agent read the web', body: 'A web page can hide instructions. Once the agent has read one, AirLock refuses file edits, and every shell command that does more than read, for the rest of that session.', result: [['Search the web', 'Allowed'], ['Then run a shell command', 'Refused']], cta: 'Connect your agent', target: 'agents' },
  { icon: Bot, who: 'Developers', title: 'Hand work to subagents', body: 'What a subagent reads also counts against the agent that started it, so handing off a task isn’t a way around the rules.', result: [['Subagent reads a page', 'Allowed'], ['Parent runs a command', 'Refused']], cta: 'Connect your agent', target: 'agents' },
  { icon: PlugZap, who: 'Platform teams', title: 'Add a new MCP server safely', body: 'Tools that nobody has classified are refused. Paste a server’s tool list to see how each one would be treated before you connect it.', result: [['Tool you classified', 'Allowed'], ['Tool nobody classified', 'Refused']], cta: 'Check an MCP server', target: 'connect' },
  { icon: FileCheck2, who: 'Security and audit', title: 'Show what an agent did', body: 'Every decision becomes a signed receipt, chained to the one before it. Open them anytime as a page you can search, filter by agent and save as a PDF, or have the last day open every morning.', result: [['Allowed call', 'Signed'], ['Refused call', 'Signed']], cta: 'See AirReceipts', target: 'receipts' },
  { icon: CreditCard, who: 'Small businesses', title: 'Keep a person on the payments', body: 'Try the demo policy: small routine payments go through, larger ones wait for your passkey, and injected instructions are refused.', result: [['Payment over your limit', 'Needs you'], ['Payment a web page asked for', 'Refused']], cta: 'Try the demo', target: 'experiences' },
  { icon: Users, who: 'Policy owners', title: 'Test a rule before you rely on it', body: 'Build any request by hand and see the answer as you type. The same request always gets the same answer.', result: [['Known action, trusted data', 'Allowed'], ['Unknown action', 'Refused']], cta: 'Open the policy lab', target: 'lab' },
]

const CHIP = { Allowed: 'bg-forest text-white', Signed: 'bg-forest text-white', Refused: 'bg-red-600 text-white', 'Needs you': 'bg-butter text-bark' }

export function UseCasesPanel({ onGo }: { onGo: (view: UseCaseTarget) => void }) {
  return (
    <div className="flex flex-col gap-8">
      <ViewHeading kicker="Use cases" title={<>Give agents real work. <em className="signature">Keep the controls.</em></>}>
        Find the job you want to hand over, see what AirLock allows and refuses, then go straight to it.
      </ViewHeading>
      <ul className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
        {USE_CASES.map((u) => (
          <li key={u.title} className="flex flex-col gap-4 rounded-[10px] bg-mint-pale p-6 text-forest">
            <p className="flex items-center gap-2 text-[14px] font-medium"><u.icon size={18} aria-hidden /> {u.who}</p>
            <h3 className="text-[26px] leading-[1.05] font-medium tracking-[-0.03em] text-balance">{u.title}</h3>
            <p className="text-[15px] leading-snug">{u.body}</p>
            <ul aria-label="What happens" className="mt-auto flex flex-col gap-2 rounded-[10px] bg-white p-3 text-[14px] text-black">
              {u.result.map(([what, verdict]) => (
                <li key={what} className="flex items-center justify-between gap-3">
                  <span>{what}</span>
                  <span className={`shrink-0 rounded-[6px] px-2 py-1 text-[12px] font-medium ${CHIP[verdict]}`}>{verdict}</span>
                </li>
              ))}
            </ul>
            <button type="button" onClick={() => onGo(u.target)} aria-label={`${u.cta}: ${u.title}`} className="flex items-center gap-2 self-start rounded-[10px] bg-forest px-4 py-3 text-[15px] font-medium text-white hover:bg-black">
              {u.cta} <ArrowRight size={16} aria-hidden />
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}
