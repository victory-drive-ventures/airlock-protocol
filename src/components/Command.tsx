// SPDX-License-Identifier: Apache-2.0
import { useRef, useState } from 'react'
import { Check, Copy } from 'lucide-react'

/** A command with a copy button. `label` names it for screen readers. */
export function Command({ code, label }: { code: string; label: string }) {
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
