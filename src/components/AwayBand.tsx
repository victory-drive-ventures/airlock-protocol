// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react'
import { ArrowRight, Fingerprint } from 'lucide-react'
import { Doors } from './Doors'

const COMMAND = 'kubectl scale deploy/api --replicas=0'
const POINTS = [
  ['See', 'what each agent is doing right now.'],
  ['Answer', 'what needs you, with your fingerprint, face or PIN.'],
  ['Stop', 'any of them, from wherever you are.'],
]
type State = 'asking' | 'checking' | 'yes' | 'no'

/** Home page: the other half of the promise. AirLock stops the call, and the person answers from anywhere. The computer and the phone here are drawings that react to each other. */
export function AwayBand({ onPhone }: { onPhone: () => void }) {
  const [state, setState] = useState<State>('asking')
  useEffect(() => {
    if (state !== 'checking') return
    const t = setTimeout(() => setState('yes'), 900)
    return () => clearTimeout(t)
  }, [state])
  const open = state === 'asking' || state === 'checking'

  return (
    <section aria-labelledby="away-band" className="grid items-center gap-10 overflow-hidden rounded-[10px] bg-mint p-6 text-forest sm:p-10 lg:p-14 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)] xl:gap-12">
      <div className="flex min-w-0 flex-col items-start gap-6">
        <h2 id="away-band" className="font-display text-[clamp(2.75rem,1.2rem+3.6vw,4.6rem)] leading-none font-medium tracking-[-0.04em] text-balance">
          Leave your desk. <em className="signature block">Stay in charge.</em>
        </h2>
        <p className="max-w-xl text-[18px] leading-snug sm:text-[20px]">
          Grab a coffee. Your agents keep working, and when AirLock stops a call, the question comes to your phone.
        </p>
        <ul className="w-full max-w-xl">
          {POINTS.map(([verb, rest]) => (
            <li key={verb} className="border-t border-forest/25 py-3 text-[17px] leading-snug last:border-b"><strong className="font-medium">{verb}</strong> {rest}</li>
          ))}
        </ul>
        <button type="button" onClick={onPhone} className="flex items-center gap-2 rounded-[10px] bg-forest px-6 py-4 text-[15px] leading-tight font-medium text-white transition-colors hover:bg-black">
          Set up your phone <ArrowRight size={16} aria-hidden />
        </button>
        <p className="max-w-xl text-[14px] leading-snug">
          Available now, and early: tried on one iPhone, with Claude Code. Your computer has to stay awake, and both devices join your own Tailscale network, a separate product that is free for personal use.
        </p>
      </div>

      <figure className="min-w-0" aria-label="Try it: answer an agent from the phone">
        <div className="relative pb-2 sm:min-h-[560px] sm:max-w-[640px]">
          <div className="rounded-[10px] bg-forest p-4 text-white sm:absolute sm:top-0 sm:left-0 sm:w-[78%] sm:p-5">
            <p className="flex items-center justify-between text-[13px] text-zinc-300"><span>Your computer</span><span>Claude Code in web-shop</span></p>
            <div className="mt-3 rounded-[8px] bg-black p-4 font-mono text-[13px] leading-relaxed break-words sm:min-h-52 sm:pr-32 xl:pr-36">
              <p className="text-mint">{COMMAND}</p>
              <p role="status" className="mt-2">
                {open ? <><span className="text-red-300">Stopped by AirLock.</span> Waiting for you.</> : state === 'yes' ? 'Allowed from your phone, once. The agent carries on.' : 'You said no. The command did not run.'}
              </p>
              {state === 'yes' && <p className="call-in mt-2 text-zinc-300">deployment.apps/api scaled</p>}
            </div>
          </div>

          <div className="relative mx-auto mt-4 h-[500px] w-[250px] max-w-full rounded-[44px] bg-black p-[9px] text-white ring-2 ring-forest sm:absolute sm:right-0 sm:bottom-0 sm:mt-0">
            <div className="flex h-full flex-col rounded-[35px] bg-canvas px-3 pt-5 pb-4">
              <p className="flex items-center gap-2 px-1 text-[13px] font-medium">
                <Doors className="size-6" /> AirLock
                <span className="ml-auto flex items-center gap-1.5 text-[12px] text-zinc-300"><span className="size-2 rounded-full bg-mint" aria-hidden />Connected</span>
              </p>
              {open ? (
                <div className="mt-6 flex flex-1 flex-col">
                  <h3 className="px-1 text-[25px] leading-[1.05] font-medium tracking-[-0.03em]">One thing <em className="signature">needs you.</em></h3>
                  <div className="call-in mt-4 rounded-[20px] bg-red-300 p-3.5 text-black">
                    <p className="flex justify-between text-[12px] font-medium"><span>Claude Code</span><span>just now</span></p>
                    <p className="mt-1.5 text-[21px] leading-tight font-medium tracking-[-0.03em]">Run a command</p>
                    <code className="mt-2.5 block rounded-[12px] bg-black p-3 font-mono text-[12px] leading-snug break-words text-mint">{COMMAND}</code>
                    <p className="mt-2.5 text-[13px] leading-snug">This can change production or destroy work that is hard to get back.</p>
                    {state === 'asking' ? (
                      <div className="mt-3.5 grid grid-cols-[1fr_1.6fr] gap-2">
                        <button type="button" onClick={() => setState('no')} className="rounded-[14px] py-3.5 text-[14px] font-medium ring-[1.5px] ring-black/40 ring-inset">Deny</button>
                        <button type="button" onClick={() => setState('checking')} className="rounded-[14px] bg-black py-3.5 text-[14px] font-medium text-white">Allow once</button>
                      </div>
                    ) : (
                      <p role="status" className="mt-3.5 flex min-h-[49px] items-center justify-center gap-2 text-[14px] font-medium"><Fingerprint size={20} aria-hidden /> Checking that it’s you</p>
                    )}
                  </div>
                </div>
              ) : (
                <div className="flex flex-1 flex-col items-center justify-center gap-5 text-center">
                  <Doors answer={state === 'yes' ? 'yes' : 'no'} className="w-[140px]" />
                  <h3 className="text-[27px] leading-[1.05] font-medium tracking-[-0.03em]">{state === 'yes' ? 'Allowed.' : 'Denied.'} <em className="signature">{state === 'yes' ? 'Off it goes.' : 'Not today.'}</em></h3>
                  <button type="button" onClick={() => setState('asking')} className="w-full rounded-[14px] bg-mint py-3.5 text-[15px] font-medium text-black">Ask again</button>
                </div>
              )}
            </div>
          </div>
        </div>
        <figcaption className="mt-4 text-[14px] leading-snug">Try the buttons. This is a demo: no command runs, and it asks for no passkey.</figcaption>
      </figure>
    </section>
  )
}
