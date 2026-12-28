// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react'
import { ArrowRight, Loader2 } from 'lucide-react'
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
export function DeveloperExperience({ api, onConnect }: { api: ScenarioRunsApi; onConnect: () => void }) {
  const [read, setRead] = useState(false)
  const [refused, setRefused] = useState(false)
  const [proofFor, setProofFor] = useState<ScenarioSpec | null>(null)
  const { ready, run } = api

  useEffect(() => {
    if (!ready) return
    if (read) void run(PAGE)
    for (const spec of [INSTALL, SCALE]) void run(spec, read ? { ...spec.input, taint_lineage: ['UNTRUSTED_EXTERNAL'] } : spec.input)
  }, [ready, read, run])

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

      <div className="flex flex-col items-start gap-4 rounded-[10px] bg-butter p-5 text-bark sm:p-8 lg:flex-1">
        <p className="max-w-3xl text-[15px] leading-snug">
          <strong className="font-medium">The phone is a design, not an app you can get yet.</strong> Today, you approve in the terminal on your computer, with a YubiKey or another passkey if you added one. The key you use here is real, but no command runs. The first time, your browser saves a passkey for this site, which you can delete in your passkey settings.
        </p>
        <button type="button" onClick={onConnect} className="mt-auto flex shrink-0 items-center gap-2 rounded-[10px] bg-forest px-5 py-3.5 text-[15px] font-medium text-white hover:bg-black">
          Connect your agent <ArrowRight size={16} aria-hidden />
        </button>
      </div>
      </div>
      <DevPhone
        state={approved ? 'approved' : !asks ? 'locked' : refused ? 'refused' : key?.phase === 'signing' ? 'signing' : 'asking'}
        lines={calls.map((spec) => [COMMAND[spec.id], verdict(spec)?.label ?? '…'])}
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

type PhoneState = 'asking' | 'signing' | 'approved' | 'refused' | 'locked'
const SAYS: Record<PhoneState, [string, string]> = {
  asking: ['Stop a production service?', 'This can take the site down, so your agent is waiting for you.'],
  signing: ['Touch your YubiKey', 'Your browser is asking for it now. A PIN, face or finger also works.'],
  approved: ['Approved', 'For this one command. Your key signed its receipt.'],
  refused: ['You refused it', 'The command did not run.'],
  locked: ['Refused for you', 'The agent read a web page, so AirLock did not let this command through.'],
}

/** The agent's terminal on a phone, with the key that approves. A design: no such app exists. */
function DevPhone({ state, lines, problem, canSign, onApprove, onRefuse, onAgain }: { state: PhoneState; lines: string[][]; problem: string; canSign: boolean; onApprove: () => void; onRefuse: () => void; onAgain: () => void }) {
  const [title, text] = SAYS[state]
  const plugged = state === 'signing' || state === 'approved'
  return (
    <section aria-label="Approval on a phone, a design" className="flex min-w-0 flex-col items-center overflow-hidden rounded-[10px] bg-haze px-4 pt-5">
      <p className="mb-4 rounded-[6px] bg-navy px-3 py-1.5 text-[14px] font-medium text-white">Design preview</p>
      <div className="relative z-10 h-[600px] w-[280px] shrink-0 rounded-[48px] bg-gradient-to-b from-zinc-700 via-zinc-900 to-zinc-800 p-[3px]">
        <div className="h-full rounded-[45px] bg-black p-[9px]">
          <div className="relative flex h-full flex-col overflow-hidden rounded-[37px] bg-black text-white">
            <StatusBar light={false} />
            <div className="flex min-h-0 flex-1 flex-col gap-3 px-5 pt-14">
              <p className="flex items-center justify-between text-[13px] font-medium"><span>web-shop</span><span className="text-mint">Agent connected</span></p>
              <ul aria-label="Terminal" className="flex flex-col gap-2.5 font-mono text-[11.5px] leading-snug">
                {lines.map(([command, verdict]) => (
                  <li key={command}>
                    <p className="break-words text-mint">&gt; {command}</p>
                    <p className="text-zinc-300">AirLock: {verdict}</p>
                  </li>
                ))}
              </ul>
            </div>
            <div className={`flex min-h-[250px] flex-col gap-2 rounded-t-[24px] p-5 pb-7 ${state === 'approved' ? 'bg-mint text-forest' : state === 'refused' || state === 'locked' ? 'bg-white text-black' : 'bg-butter text-bark'}`}>
              <div role="status" className="flex flex-col gap-2">
                <h3 className="text-[23px] leading-[1.05] font-medium tracking-[-0.03em] text-balance">{title}</h3>
                <p className="text-[13.5px] leading-snug">{problem && state === 'asking' ? problem : text}</p>
              </div>
              <div className="mt-auto flex flex-col gap-2">
                {state === 'asking' && (
                  <>
                    <button type="button" disabled={!canSign} onClick={onApprove} className="rounded-full bg-bark py-3 text-[15px] font-medium text-white disabled:opacity-50">Approve with a key</button>
                    <button type="button" onClick={onRefuse} className="rounded-full py-3 text-[15px] font-medium ring-1 ring-bark ring-inset">Refuse</button>
                  </>
                )}
                {state === 'signing' && <p className="flex items-center justify-center gap-2 py-3 text-[14px] font-medium"><Loader2 size={16} className="animate-spin" aria-hidden /> Waiting for your key</p>}
                {(state === 'approved' || state === 'refused') && <button type="button" onClick={onAgain} className="rounded-full bg-black py-3 text-[15px] font-medium text-white">Ask again</button>}
              </div>
            </div>
          </div>
        </div>
      </div>
      <svg viewBox="0 0 56 118" className={`h-[118px] w-14 shrink-0 transition-transform duration-500 ease-out motion-reduce:transition-none ${plugged ? '-translate-y-[22px]' : 'translate-y-[18px]'}`} aria-hidden>
        <rect x="19" y="0" width="18" height="26" rx="4" fill="#c9c9c2" />
        <rect x="4" y="22" width="48" height="92" rx="10" fill="#111" />
        <circle cx="28" cy="60" r="14" fill={state === 'approved' ? '#8cf5c3' : '#d8b13c'} />
        <circle cx="28" cy="102" r="4" fill="#b5ccf0" />
      </svg>
    </section>
  )
}
