// SPDX-License-Identifier: Apache-2.0
import { useEffect, type ReactNode } from 'react'
import { NPM } from '../lib/agents'
import { MORNING_COMMAND } from '../lib/docs'
import { Command } from './Command'
import { ReceiptsPreview } from './ReceiptsPreview'
import { ViewHeading } from './ViewHeading'

// Every command here was run on Windows 11 against the published package. On Ubuntu and macOS, `receipts --no-open` and
// `receipt verify` were run too (2026-12-23), and on Ubuntu the morning schedule; opening the browser was not. Say so when that changes.
const SHORTCUTS: { title: string; body: ReactNode; code: string; note?: ReactNode }[] = [
  { title: 'Open your receipts', body: 'Search them, filter by agent, open a block to see what led to it, or save the page as a PDF.', code: `${NPM} receipts` },
  { title: 'Get them every morning', body: 'Run this once. The last 24 hours open in your browser at 8 AM, and nothing opens if your agents did nothing.', code: MORNING_COMMAND, note: <>Add a time such as <code>07:30</code> to change it, or <code>off</code> to stop it. If your computer was off, the summary opens when you’re back. AirLock schedules nothing until you run this.</> },
  { title: 'Watch them live', body: 'Keep the page open while your agents work. It updates itself about every 10 seconds.', code: `${NPM} receipts --watch`, note: 'New receipts appear when an agent finishes its turn. Press Ctrl+C in the terminal to stop.' },
  { title: 'Catch up on the last 24 hours', body: 'The daily summary shows only the last day, and opens nothing if your agents did nothing.', code: `${NPM} receipts --daily` },
  { title: 'Type less', body: <>Install the command once. After that, <code>airlock-mcp receipts</code> is all you type.</>, code: 'npm install -g @victorydriveventures/airlock-mcp', note: 'Run it again after an AirLock update, so the short command stays current.' },
  { title: 'Check the record in the terminal', body: 'Checks every receipt and signature, then prints the newest fingerprint, or the first problem.', code: `${NPM} receipt verify --ledger opfs`, note: 'Save the fingerprint somewhere else. Paste it into AirReceipts later to prove the whole record wasn’t replaced.' },
  { title: 'Save fingerprints by itself', body: 'After every turn, saves the newest fingerprint to a folder you choose, and warns you if older receipts were changed or removed.', code: `${NPM} receipt backup --folder "<your folder>"`, note: <>Put your own folder between the quotes. Use one that keeps old versions, such as a synced folder. To stop, run <code>receipt backup --off</code>.</> },
  { title: 'Find out why something was refused', body: 'Decides a past call again with the same policy, and shows whether something the agent read earlier caused the answer.', code: `${NPM} receipt replay 12`, note: 'Change 12 to the number of your receipt.' },
]

export function ReceiptsPanel({ onConnect }: { onConnect: () => void }) {
  useEffect(() => {
    const before = document.title
    document.title = 'AirLock: AirReceipts'
    return () => void (document.title = before)
  }, [])

  return (
    <div className="flex flex-col gap-8">
      <div className="grid items-center gap-8 lg:grid-cols-2">
        <ViewHeading kicker="AirLock: AirReceipts" title={<>Your receipts, <em className="signature">anytime.</em></>}>
          AirLock keeps a signed receipt for every action it checks. Open them whenever you like to see what your agents did, what was blocked and why, and whether the record was changed.
        </ViewHeading>
        <ReceiptsPreview />
      </div>

      <h3 className="mt-4 text-[28px] leading-tight font-medium tracking-[-0.03em] text-white">Shortcuts</h3>
      <ul className="-mt-4 grid gap-3 lg:grid-cols-2">
        {SHORTCUTS.map((s) => (
          <li key={s.title} className="flex min-w-0 flex-col rounded-[10px] bg-white p-6 text-black [&_code]:font-mono [&_code]:text-[0.9em]">
            <h4 className="text-[22px] leading-tight font-medium tracking-[-0.02em]">{s.title}</h4>
            <p className="mt-2 mb-2 text-[15px] leading-snug">{s.body}</p>
            <Command code={s.code} label={s.title} />
            {s.note && <p className="mt-3 text-[14px] leading-snug text-slate-600">{s.note}</p>}
          </li>
        ))}
      </ul>

      <section aria-labelledby="receipts-private" className="rounded-[10px] bg-butter p-6 text-bark sm:p-8">
        <h3 id="receipts-private" className="text-[22px] leading-tight font-medium tracking-[-0.02em]">What’s in a receipt</h3>
        <ul className="mt-3 flex max-w-[46rem] flex-col gap-2 text-[15px] leading-snug">
          <li><strong className="font-medium">Included:</strong> the agent, the tool, the decision, the reason and the time.</li>
          <li><strong className="font-medium">Left out:</strong> the command itself, its contents and the person’s name.</li>
          <li><strong className="font-medium">Private:</strong> AirReceipts opens from a file on your computer, and its own rules stop it from sending anything.</li>
        </ul>
      </section>
      <div>
        <p className="text-[14px] text-zinc-300">Needs AirLock connected to your agent, and Node.js 20.19 or later. Works on Windows and Ubuntu. If the page doesn’t open by itself, open the file the command names.</p>
        <button type="button" onClick={onConnect} className="mt-4 rounded-[10px] bg-white px-6 py-4 text-[15px] font-medium text-black hover:bg-mint">Connect your agent</button>
      </div>
    </div>
  )
}
