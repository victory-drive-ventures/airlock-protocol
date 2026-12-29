// SPDX-License-Identifier: Apache-2.0
import { BENCHMARK_COMMAND, BENCHMARK_RUN, REFUSAL, THIRD_PARTY_RUN } from '../lib/docs'
import { Command } from './Command'

const PAGE = 'https://github.com/victory-drive-ventures/airlock-protocol/blob/main/benchmarks/README.md'

/** Beside the claim, the way to check it: a real refusal, a run to copy, and who has checked it so far. */
export function HeroProof() {
  return (
    <section aria-labelledby="hero-proof" className="w-full min-w-0 rounded-[10px] bg-panel p-4 text-left text-white ring-1 ring-white/15 ring-inset sm:p-5">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h2 id="hero-proof" className="text-[17px] font-medium">Check it yourself</h2>
        <a href={`${PAGE}#run-it-yourself`} className="rounded-[10px] bg-butter px-3 py-1.5 text-[14px] font-medium text-bark hover:underline">
          Last third-party run: {THIRD_PARTY_RUN ?? 'none yet'}
        </a>
      </div>
      <div className="mt-3 grid gap-4">
        <div className="min-w-0">
          <h3 className="text-[14px] text-zinc-300">What a refusal says</h3>
          <div className="mt-2 rounded-[10px] bg-black p-4 font-mono text-[13px] leading-relaxed break-words">
            <p className="text-mint">{REFUSAL.command}</p>
            <p>{REFUSAL.text}</p>
          </div>
          <p className="mt-2 text-[13px] leading-snug text-zinc-300">Real output, after the agent read a web page. The full message also says what locked the session and how you can allow the call.</p>
        </div>
        <div className="min-w-0">
          <h3 className="text-[14px] text-zinc-300">Run our test cases on your computer</h3>
          <Command code={BENCHMARK_COMMAND} label="Run the test cases" />
          <p className="mt-2 text-[13px] leading-snug text-zinc-300">
            Needs Git and Node.js. It only asks AirLock for answers and runs none of the test commands. Our own run
            of {BENCHMARK_RUN.version}: {BENCHMARK_RUN.stopped} attacks stopped, {BENCHMARK_RUN.ran} ordinary tasks allowed.
          </p>
        </div>
      </div>
    </section>
  )
}
