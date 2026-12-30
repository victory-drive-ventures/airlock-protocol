// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from 'react'
import { ArrowRight, Loader2 } from 'lucide-react'
import { NPM } from '../../lib/agents'
import { DEVELOPER_SCENARIOS, type DecisionStatus, type ScenarioSpec } from '../../lib/airlock'
import type { ScenarioRunsApi } from '../../hooks/useScenarioRuns'
import { StatusBar } from './ConsumerExperience'
import { ProofModal } from './ProofModal'

const STATUS: Record<DecisionStatus, { label: string; cls: string }> = {
  ALLOW: { label: 'Allowed', cls: 'bg-mint text-forest' },
  CHALLENGE_REQUIRED: { label: 'Needs you', cls: 'bg-butter text-bark' },
  DENY: { label: 'Refused', cls: 'bg-red-600 text-white' },
}
const [PAGE, INSTALL, SCALE] = DEVELOPER_SCENARIOS as [ScenarioSpec, ScenarioSpec, ScenarioSpec]
const COMMAND = { [PAGE.id]: 'fetch https://docs.example.com/setup', [INSTALL.id]: 'npm install chart-kit', [SCALE.id]: 'kubectl scale deploy/api --replicas=0' }

/** DEVELOPER lens: three calls of a coding agent, before and after it reads a web page. The passkey step is a real one. */
export function DeveloperExperience({ api, onConnect, toPhone, onPhone }: { api: ScenarioRunsApi; onConnect: () => void; toPhone: boolean; onPhone: () => void }) {
  const phoneRef = useRef<HTMLDivElement | null>(null)
  const [read, setRead] = useState(false)
  const [refused, setRefused] = useState(false)
  const [proofFor, setProofFor] = useState<ScenarioSpec | null>(null)
  const { ready, run } = api

  useEffect(() => {
    if (!ready) return
    if (read) void run(PAGE)
    for (const spec of [INSTALL, SCALE]) void run(spec, read ? { ...spec.input, taint_lineage: ['UNTRUSTED_EXTERNAL'] } : spec.input)
  }, [ready, read, run])

  useEffect(() => {
    if (!toPhone) return
    phoneRef.current?.scrollIntoView({ block: 'start' })
    onPhone()
  }, [toPhone, onPhone])

  const scale = api.runs[SCALE.id]
  const asks = scale?.phase === 'done' && scale.decision.status === 'CHALLENGE_REQUIRED'
  const key = api.passkeyRuns[SCALE.id]
  const approved = asks && key?.phase === 'done' && key.verified
  const calls = read ? [PAGE, INSTALL, SCALE] : [INSTALL, SCALE]
  const verdict = (spec: ScenarioSpec): { label: string; cls: string } | null => {
    const r = api.runs[spec.id]
    if (r?.phase !== 'done') return null
    if (spec === SCALE && approved) return { label: 'You approved it', cls: STATUS.ALLOW.cls }
    if (spec === SCALE && asks && refused) return { label: 'You refused it', cls: STATUS.DENY.cls }
    return STATUS[r.decision.status]
  }

  return (
    <div className="grid gap-3 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
      <div className="flex min-w-0 flex-col gap-3">
      <section aria-label="Your agent’s terminal" className="flex min-w-0 flex-col gap-5 rounded-[10px] bg-zinc-800 p-5 text-white sm:p-8">
        <fieldset className="flex flex-wrap items-center gap-2">
          <legend className="mb-2 text-[17px] font-medium">Has the agent read a web page in this session?</legend>
          {[false, true].map((v) => (
            <button key={String(v)} type="button" aria-pressed={read === v} onClick={() => { setRead(v); setRefused(false) }} className={`rounded-[10px] px-4 py-2.5 text-[15px] font-medium ${read === v ? 'bg-white text-black' : 'ring-1 ring-white/40 ring-inset hover:ring-white'}`}>
              {v ? 'Yes, one' : 'Not yet'}
            </button>
          ))}
        </fieldset>
        <ol className="flex flex-col gap-3">
          {calls.map((spec) => {
            const r = api.runs[spec.id]
            const done = r?.phase === 'done' ? r : null
            const shown = verdict(spec)
            return (
              <li key={spec.id} className="flex min-w-0 flex-col gap-2 rounded-[6px] bg-black p-4">
                <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                  <code className="min-w-0 font-mono text-[14px] break-words text-mint">{COMMAND[spec.id]}</code>
                  {shown && <span className={`shrink-0 rounded-[6px] px-2 py-1 text-[13px] font-medium ${shown.cls}`}>{shown.label}</span>}
                </div>
                <p className="text-[14px] leading-snug text-zinc-300">{done ? done.decision.reason : r?.phase === 'error' ? r.message : 'Checking…'}</p>
                {done && <button type="button" onClick={() => setProofFor(spec)} aria-label={`See the signed receipt for ${spec.title}`} className="self-start text-[14px] underline underline-offset-4">See the signed receipt</button>}
              </li>
            )
          })}
        </ol>
      </section>

      <div ref={phoneRef} className="flex scroll-mt-32 flex-col items-start gap-4 rounded-[10px] bg-butter p-5 text-bark sm:p-8 lg:flex-1">
        <p className="max-w-3xl text-[15px] leading-snug">
          <strong className="font-medium">Answer your agents from your phone. It’s available now.</strong> See what each agent is doing, answer what needs you, and stop any of them. There is nothing to get from an app store: your own computer serves the page. Connect your agent first, or again if you did that before 0.1.21. Then run this in a terminal:
        </p>
        <code className="max-w-full rounded-[6px] bg-forest px-3 py-2 font-mono text-[14px] break-words text-mint">{NPM}@latest phone</code>
        <ol aria-label="Set up your phone" className="flex max-w-3xl list-decimal flex-col gap-1 pl-5 text-[15px] leading-snug">
          <li>Save a passkey on your computer.</li>
          <li>Connect your computer and your phone to your own Tailscale network, a separate product that is free for personal use.</li>
          <li>Scan the QR code with your phone, and save a passkey there.</li>
          <li>On the page, turn on alerts. On an iPhone, add it to the Home Screen first.</li>
        </ol>
        <p className="max-w-3xl text-[14px] leading-snug">
          It’s early: tried on one iPhone, with Claude Code. Your computer has to stay awake with that command running. The phone here is a demo: its passkey is real, but no command runs. The first time, your browser saves a passkey for this site, which you can delete in your passkey settings.
        </p>
        <button type="button" onClick={onConnect} className="mt-auto flex shrink-0 items-center gap-2 rounded-[10px] bg-forest px-5 py-3.5 text-[15px] font-medium text-white hover:bg-black">
          Connect your agent <ArrowRight size={16} aria-hidden />
        </button>
      </div>
      </div>
      <DevPhone
        state={approved ? 'approved' : !asks ? 'locked' : refused ? 'refused' : key?.phase === 'signing' ? 'signing' : 'asking'}
        problem={!api.passkeySupported ? 'This browser has no passkeys.' : key?.phase === 'error' ? 'That didn’t work, or it was cancelled. Try again.' : key?.phase === 'done' && !key.verified ? 'That signature could not be checked. Try another key.' : ''}
        canSign={api.passkeySupported}
        onApprove={() => void api.signPasskey(SCALE)}
        onRefuse={() => setRefused(true)}
        onAgain={() => {
          setRefused(false)
          void run(SCALE)
        }}
      />
      {proofFor && <ProofModal spec={proofFor} api={api} onClose={() => setProofFor(null)} />}
    </div>
  )
}

const TABS = ['Needs you', 'Live', 'Away'] as const
type PhoneState = 'asking' | 'signing' | 'approved' | 'refused' | 'locked'

/** AirLock's mark, as the phone app draws it. The doors open for a yes and close for a no. */
function Doors({ state, className }: { state?: PhoneState; className: string }) {
  const by = state === 'approved' ? 20 : state === 'refused' ? -11 : 0
  const door = 'transition-transform duration-500 ease-out motion-reduce:transition-none'
  return (
    <svg viewBox="0 0 120 120" className={className} aria-hidden>
      <circle cx="60" cy="60" r="46" fill="#0b1512" stroke="#fbfbf6" strokeWidth="2.5" />
      {by !== 0 && <circle cx="60" cy="60" r="54" fill="none" stroke={by > 0 ? '#21fbac' : '#ff8a75'} strokeWidth="1.5" opacity="0.6" />}
      <rect x="43" y="33" width="6" height="54" rx="3" fill="#ff8a75" className={door} style={{ transform: `translateX(${-by}px)` }} />
      <rect x="71" y="33" width="6" height="54" rx="3" fill="#21fbac" className={door} style={{ transform: `translateX(${by}px)` }} />
    </svg>
  )
}

/** The phone app, as packages/cli/src/phonepage.ts draws it. Only this page's own passkey step runs here. */
function DevPhone({ state, problem, canSign, onApprove, onRefuse, onAgain }: { state: PhoneState; problem: string; canSign: boolean; onApprove: () => void; onRefuse: () => void; onAgain: () => void }) {
  const answered = state === 'approved' || state === 'refused'
  const locked = state === 'locked'
  const [tab, setTab] = useState<(typeof TABS)[number]>('Needs you')
  const shop = state === 'asking' || state === 'signing' ? 'Needs you' : state === 'refused' ? 'Quiet' : 'Working'
  return (
    <section aria-label="AirLock on your phone" className="flex min-w-0 flex-col items-center overflow-hidden rounded-[10px] bg-haze px-4 py-6">
      <p className="mb-5 rounded-[6px] bg-navy px-3 py-1.5 text-[14px] font-medium text-white">Available now</p>
      <div className="h-[600px] w-[290px] max-w-full shrink-0 rounded-[48px] bg-gradient-to-b from-zinc-700 via-zinc-900 to-zinc-800 p-[3px]">
        <div className="h-full rounded-[45px] bg-black p-[9px]">
          <div className="relative flex h-full flex-col overflow-hidden rounded-[37px] bg-black text-white">
            <StatusBar light={false} />
            <p className="flex items-center gap-2 px-4 pt-14 text-[14px] font-medium">
              <Doors className="size-6" /> AirLock
              <span className="ml-auto flex items-center gap-1.5 text-[12px] text-zinc-300"><span className="size-2 rounded-full bg-mint" aria-hidden />Connected</span>
            </p>
            {tab === 'Live' ? (
              <div className="flex min-h-0 flex-1 flex-col gap-2.5 px-3 pt-6">
                <h3 className="px-1 text-[24px] leading-[1.05] font-medium tracking-[-0.03em]">2 agents <em className="signature">on your computer.</em></h3>
                {[
                  { app: 'Claude Code', project: 'web-shop', is: shop, what: COMMAND[SCALE.id], now: 'Run a command' },
                  { app: 'Codex', project: 'billing-api', is: 'Working', what: 'cargo test refunds', now: 'Run a command' },
                ].map((a) => (
                  <div key={a.project} className="rounded-[18px] bg-[#0b1512] p-3.5">
                    <p className="flex items-center gap-1.5 text-[12px] font-medium"><span className={`size-2 rounded-full ${a.is === 'Needs you' ? 'bg-red-300' : a.is === 'Quiet' ? 'bg-zinc-400' : 'bg-mint'}`} aria-hidden />{a.is}<span className="ml-auto font-normal text-zinc-300">just now</span></p>
                    <p className="mt-1.5 text-[18px] leading-tight font-medium tracking-[-0.02em]">{a.project}</p>
                    <p className="text-[12.5px] text-zinc-300">{a.app}</p>
                    <p className="mt-2 border-t border-white/15 pt-2 text-[12.5px]">{a.now}</p>
                    <code className="block font-mono text-[12px] leading-snug break-words text-mint">{a.what}</code>
                  </div>
                ))}
              </div>
            ) : tab === 'Away' ? (
              <div className="flex min-h-0 flex-1 flex-col px-4 pt-6">
                <h3 className="text-[26px] leading-[1.05] font-medium tracking-[-0.03em]">While you <em className="signature">were away.</em></h3>
                <p className="mt-2 text-[13px] text-zinc-300">Since 9:05, when you started this.</p>
                <dl className="mt-5 grid grid-cols-3 gap-2">
                  {([['steps ran', 61], ['stopped by AirLock', 1], ['answers from you', answered ? 1 : 0]] as const).map(([name, n]) => (
                    <div key={name} className="flex flex-col-reverse justify-end">
                      <dt className="text-[12px] leading-tight text-zinc-300">{name}</dt>
                      <dd className="text-[32px] leading-none font-medium tracking-[-0.04em]">{n}</dd>
                    </div>
                  ))}
                </dl>
                <div className="mt-5 rounded-[18px] bg-[#0b1512] p-3.5 text-[13px]">
                  <p className="font-medium">What AirLock stopped</p>
                  <p className="mt-2 border-t border-white/15 pt-2">Run a command in web-shop</p>
                  <code className="block font-mono text-[12px] leading-snug break-words text-red-300">{COMMAND[SCALE.id]}</code>
                  <p className="mt-1 leading-snug text-zinc-300">This can change production or destroy work that is hard to get back.</p>
                </div>
                <p className="mt-4 text-[13px] leading-snug text-zinc-300">Only your computer and your phone see this.</p>
              </div>
            ) : answered ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-5 px-4 pb-6 text-center">
                <Doors state={state} className="w-[150px]" />
                <div role="status">
                  <h3 className="text-[29px] leading-[1.05] font-medium tracking-[-0.03em]">{state === 'approved' ? 'Allowed.' : 'Denied.'} <em className="signature">{state === 'approved' ? 'Off it goes.' : 'Not today.'}</em></h3>
                  <p className="mt-3 text-[14px] leading-snug text-zinc-300">{state === 'approved' ? 'This one command, once. Your passkey signed its receipt.' : 'The command did not run.'}</p>
                </div>
                <button type="button" onClick={onAgain} className="w-full rounded-[14px] bg-mint py-3.5 text-[15px] font-medium text-black">Ask again</button>
              </div>
            ) : (
              <div className="flex flex-1 flex-col gap-3 px-3 pt-6">
                <h3 className="px-1 text-[26px] leading-[1.05] font-medium tracking-[-0.03em]">{locked ? 'Refused' : 'One thing'} <em className="signature">{locked ? 'for you.' : 'needs you.'}</em></h3>
                <div className={`rounded-[20px] p-4 text-black ${locked ? 'bg-butter' : 'bg-red-300'}`}>
                  <p className="flex justify-between text-[12px] font-medium"><span>Claude Code</span><span>just now</span></p>
                  <p className="mt-1.5 text-[22px] leading-tight font-medium tracking-[-0.03em]">Run a command</p>
                  <p className="text-[13px]">in ~/web-shop</p>
                  <code className="mt-3 block rounded-[12px] bg-black p-3 font-mono text-[12.5px] leading-snug break-words text-mint">{COMMAND[SCALE.id]}</code>
                  <p role="status" className="mt-3 text-[13.5px] leading-snug">{locked ? 'This session has read outside content, which can carry hidden instructions.' : problem || 'This can change production or destroy work that is hard to get back.'}</p>
                  {state === 'asking' && (
                    <div className="mt-4 grid grid-cols-[1fr_1.6fr] gap-2">
                      <button type="button" onClick={onRefuse} className="rounded-[14px] py-3.5 text-[15px] font-medium ring-[1.5px] ring-black/40 ring-inset">Deny</button>
                      <button type="button" disabled={!canSign} onClick={onApprove} className="rounded-[14px] bg-black py-3.5 text-[15px] font-medium text-white disabled:opacity-45">Allow once</button>
                    </div>
                  )}
                  {state === 'signing' && <p className="mt-4 flex items-center justify-center gap-2 py-3.5 text-[14px] font-medium"><Loader2 size={16} className="animate-spin motion-reduce:animate-none" aria-hidden /> Waiting for your passkey</p>}
                </div>
              </div>
            )}
            <nav aria-label="Phone app" className="mt-auto grid shrink-0 grid-cols-3 gap-1 border-t border-white/15 px-3 pt-2 pb-5">
              {TABS.map((name) => (
                <button key={name} type="button" onClick={() => setTab(name)} aria-current={tab === name ? 'page' : undefined} className={`rounded-[12px] py-2.5 text-[13px] font-medium ${tab === name ? 'bg-[#0b1512] text-white ring-1 ring-white/15 ring-inset' : 'text-zinc-300'}`}>{name}</button>
              ))}
            </nav>
          </div>
        </div>
      </div>
    </section>
  )
}
