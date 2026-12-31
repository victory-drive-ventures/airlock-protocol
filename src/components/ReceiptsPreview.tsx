// SPDX-License-Identifier: Apache-2.0
import { Check, X } from 'lucide-react'

const ROWS = [
  { time: '9:14 AM', what: 'Run a command, change a file or deploy', by: 'Codex, Command line', ok: false },
  { time: '9:13 AM', what: 'Read outside content', by: 'Codex, Web', ok: true },
  { time: '8:52 AM', what: 'Read or look up something locally', by: 'Claude Code, Files', ok: true },
]

/** A drawing of the page that `airlock-mcp receipts` opens (viewer/receipts.html), in its colours and words. */
export function ReceiptsPreview() {
  return (
    <figure className="min-w-0 rounded-[10px] border border-white/15 bg-canvas p-4 text-left text-white sm:p-6">
      <figcaption className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="text-[17px] font-medium">AirLock: AirReceipts</span>
        <span className="text-[13px] text-zinc-300">Example data</span>
      </figcaption>
      <div className="mt-4 rounded-[10px] bg-seal p-4 text-forest">
        <p className="text-[21px] leading-tight font-medium">Verified: no changes found</p>
        <p className="mt-1 text-[14px]">All 3 receipts are in order, and every seal matches.</p>
      </div>
      <dl className="mt-3 grid grid-cols-3 gap-2">
        {[['3', 'Checked', 'text-white'], ['2', 'Allowed', 'text-seal'], ['1', 'Blocked', 'text-[#ff8a80]']].map(([n, label, tone]) => (
          <div key={label} className="flex flex-col-reverse rounded-[10px] bg-panel p-3">
            <dt className="text-[13px]">{label}</dt>
            <dd className={`text-[26px] leading-none font-medium ${tone}`}>{n}</dd>
          </div>
        ))}
      </dl>
      <ul className="mt-3">
        {ROWS.map((r) => (
          <li key={r.time} className="flex items-center gap-3 border-t border-white/15 py-3">
            <span className="min-w-0 flex-1">
              <span className="block text-[15px] leading-snug font-medium">{r.what}</span>
              <span className="text-[13px] text-zinc-300">{r.time}, {r.by}</span>
            </span>
            <span className={`flex shrink-0 items-center gap-1 rounded-full border border-current px-2.5 py-1 text-[13px] font-medium ${r.ok ? 'text-seal' : 'text-[#ff8a80]'}`}>
              {r.ok ? <Check size={13} aria-hidden /> : <X size={13} aria-hidden />} {r.ok ? 'Allowed' : 'Blocked'}
            </span>
          </li>
        ))}
      </ul>
      <p className="rounded-[10px] bg-panel p-3 text-[14px] leading-snug"><strong className="font-medium">Why it was blocked:</strong> the agent had already read outside content, which could carry hidden instructions.</p>
    </figure>
  )
}

