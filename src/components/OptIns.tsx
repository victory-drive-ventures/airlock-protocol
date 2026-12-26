// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { CLOUD_COMMAND, MANAGED_COMMAND } from '../lib/docs'
import { Command } from './Command'

/** Places other than the visitor's own device. Closed at first: AirLock is local first. */
export function OptIns() {
  return (
    <section aria-labelledby="opt-in-title">
      <h3 id="opt-in-title" className="text-[24px] leading-tight font-medium tracking-[-0.02em]">Beyond your device</h3>
      <p className="mt-2 max-w-2xl text-[15px] leading-snug text-zinc-300">
        AirLock is local first and open source: the steps above run on your own device, and need nothing from this section.
      </p>
      <div className="mt-4 flex max-w-3xl flex-col gap-3">
        <OptIn name="For IT teams: every person on a computer" status="Claude Code only. Needs an administrator.">
          <p>This runs AirLock in every project, for everyone who uses the computer. A project&rsquo;s settings, or a person&rsquo;s own, can&rsquo;t switch it off. Name the services your agents may use:</p>
          <Command code={`${MANAGED_COMMAND} --services github,slack`} label="Set up AirLock for everyone on a computer" />
          <ul className="mt-4 flex list-disc flex-col gap-2 pl-5">
            <li>On Windows, open Command Prompt with &ldquo;Run as administrator&rdquo;. On Mac and Linux, run it as root.</li>
            <li>Node.js has to be installed for the whole computer, not for one person.</li>
            <li>You need Claude Code 2.1.295 or later. Type <code>/status</code> in it to check: it should list Enterprise managed settings.</li>
            <li>To remove it, run the command again with <code>--remove</code>.</li>
            <li>For many computers at once, the Demo page makes the script for Intune, Jamf or your fleet tool. Choose Institutions, then Devices &amp; rollout.</li>
            <li>Tested as a real installation on Windows 11 and Ubuntu. On Mac, try it on one computer first.</li>
          </ul>
        </OptIn>
        <OptIn name="Claude Code in the cloud" status="Optional">
          <p>A cloud session gets only a copy of your repository, so AirLock has to be in it. Run this in the repository&rsquo;s top folder, then commit and push:</p>
          <Command code={CLOUD_COMMAND} label="Add AirLock to a repository" />
          <ul className="mt-4 flex list-disc flex-col gap-2 pl-5">
            <li>AirLock then runs on Anthropic&rsquo;s computer, not on your device.</li>
            <li>It covers sessions that start with this one repository. Sessions with several repositories, and cloud threads in Claude Code Projects, skip its hooks.</li>
            <li>Receipts are lost when the cloud computer is discarded.</li>
            <li>It also applies to everyone who opens the repository in Claude Code. They need Node.js 20.19 or later, or every tool call is refused.</li>
          </ul>
        </OptIn>
      </div>
    </section>
  )
}

function OptIn({ name, status, children }: { name: string; status: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="min-w-0 rounded-[10px] bg-white text-black">
      <h4>
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex min-h-16 w-full items-center gap-3 rounded-[10px] p-5 text-left">
          <span className="flex-1">
            <span className="block text-[17px] font-medium">{name}</span>
            <span className="text-[14px] text-slate-600">{status}</span>
          </span>
          <ChevronDown size={20} aria-hidden className={open ? 'rotate-180' : ''} />
        </button>
      </h4>
      {open && <div className="px-5 pb-5 text-[15px] leading-snug text-slate-700">{children}</div>}
    </div>
  )
}
