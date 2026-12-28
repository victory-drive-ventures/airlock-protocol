// SPDX-License-Identifier: Apache-2.0
import { NPM } from '../lib/agents'
import { MORNING_COMMAND } from '../lib/docs'
import type { ReactNode } from 'react'
import { ViewHeading } from './ViewHeading'



const TOPICS: { id: string; title: string; body: ReactNode }[] = [
  { id: 'refused', title: 'My agent was refused. What now?', body: <>
    <p>The message names the rule and the reason. The usual one: the agent read a web page, so file edits and most shell commands are off for the rest of that session. If it says that a person has to approve the call, the command can destroy work, or would change the agent’s own settings.</p>
    <p><strong>To allow just that call,</strong> read it and approve it in your own terminal, with the code from the message. Then tell the agent to try again:</p>
    <Code>{`${NPM} approve <code>`}</Code>
    <p>For an edit, add <code>--edits 15</code> to allow file edits in that project for 15 minutes.</p>
    <p><strong>Start a new session</strong> to get everything back. If you have checked what the agent read, you can clear the session yourself:</p>
    <Code>{`${NPM} session reset <code>`}</Code>
    <p>To see what caused a refusal, use the receipt’s number:</p>
    <Code>{`${NPM} receipt replay 12`}</Code>
  </> },
  { id: 'default', title: 'What does it allow by default?', body: <ul>
    <li><strong>Reading files and searching code:</strong> allowed.</li>
    <li><strong>Reading the web:</strong> allowed, but it limits shell commands and file edits, as below. After that, the agent can still search, and open pages it has opened before or that a search found. Any other address could carry data out, so it is refused.</li>
    <li><strong>Shell commands and file edits:</strong> allowed until the session reads the web. After that, commands that only read still run, such as <code>git log</code>, <code>git diff</code> and <code>ls</code>. In Devin they don’t, because it doesn’t say which folder a command runs in.</li>
    <li><strong>Commands that can destroy work, and changes to the agent’s own settings:</strong> always wait for your approval. Deleting your whole project, a forced push and <code>npm publish</code> are examples.</li>
    <li><strong>Claude in Chrome:</strong> opening and reading pages is allowed. After that, clicking and typing need your approval, one call at a time.</li>
    <li><strong>Tools nobody has classified,</strong> including your other MCP servers: refused until you add rules for them.</li>
  </ul> },
  { id: 'mcp', title: 'Allow one of my own MCP tools', body: <>
    <p>AirLock has rules for 56 services, such as Notion and Slack. Add the ones you use:</p>
    <Code>{`${NPM} service add notion`}</Code>
    <p>Not one of them? List the tool in a JSON file, then set <code>AIRLOCK_TOOL_MAP</code> to that file’s path. That file is used instead of the rules you added above. This example treats a tool like reading a web page:</p>
    <Code>{'{ "mcp__tracker__get_issue": { "action": "mcp.browser.extract_dom", "taint_lineage": [] } }'}</Code>
  </> },
  { id: 'receipts', title: 'See what my agents did', body: <>
    <p>This opens AirReceipts in your browser, with every action, the reason for each block, and a check that the record wasn’t changed:</p>
    <Code>{`${NPM} receipts`}</Code>
    <p>Receipts stay on your computer, in <code>~/.airlock</code>. A new one appears when your agent finishes its turn.</p>
    <p>To have the last 24 hours open every morning, run this once. Add <code>off</code> to stop it:</p>
    <Code>{MORNING_COMMAND}</Code>
  </> },
  { id: 'limits', title: 'What doesn’t it do?', body: <ul>
    <li><strong>It is a guardrail, not a sandbox.</strong> AirLock decides, and your agent’s own software enforces the answer.</li>
    <li><strong>It reads commands as text.</strong> <code>curl</code> in a shell command counts as reading the web, and so does a script the agent wrote to do it. A program that was already in your project does not.</li>
    <li><strong>It works in command-line tools only.</strong> Desktop apps are not supported.</li>
    <li><strong>It does not work in Slack.</strong> Claude in Slack skips a repository’s hooks, and AirLock needs a hook to block anything.</li>
  </ul> },
  { id: 'privacy', title: 'Does anything leave my computer?', body: <p>AirLock sends nothing to us or anyone else. The policy, the signing key and the receipts all stay on your device, with three exceptions that you choose: the optional cloud setup, which runs on Anthropic’s computer, <code>audit connect</code>, which copies receipts to your organization’s collector, and <code>receipt anchor</code>, which sends a scrambled fingerprint to public timestamp servers. Your agent still talks to its own provider as usual.</p> },
]

export function GuidePanel({ onConnect, onReceipts, onDocs }: { onConnect: () => void; onReceipts: () => void; onDocs: () => void }) {
  return (
    <div className="flex flex-col gap-8">
      <ViewHeading kicker="Guide" title={<>Short answers, <em className="signature">real commands.</em></>}>
        What to do when something is refused, how to allow your own tools, and what AirLock doesn&rsquo;t cover.
      </ViewHeading>
      <div className="grid items-start gap-3 lg:grid-cols-2">
        {TOPICS.map((t) => (
          <section key={t.id} aria-labelledby={`guide-${t.id}`} className="min-w-0 rounded-[10px] bg-white p-6 text-black">
            <h3 id={`guide-${t.id}`} className="text-[22px] leading-tight font-medium tracking-[-0.02em]">{t.title}</h3>
            <div className="mt-3 flex flex-col gap-3 text-[15px] leading-snug [&_code]:font-mono [&_code]:text-[0.9em] [&_ul]:flex [&_ul]:flex-col [&_ul]:gap-2 [&_strong]:font-medium">{t.body}</div>
          </section>
        ))}
      </div>
      <div className="flex flex-wrap gap-3">
        <button type="button" onClick={onConnect} className="rounded-[10px] bg-white px-6 py-4 text-[15px] font-medium text-black hover:bg-mint">Connect your agent</button>
        <button type="button" onClick={onReceipts} className="rounded-[10px] border border-white px-6 py-4 text-[15px] font-medium text-white hover:bg-white hover:text-black">See all receipt shortcuts</button>
        <button type="button" onClick={onDocs} className="rounded-[10px] border border-white px-6 py-4 text-[15px] font-medium text-white hover:bg-white hover:text-black">Read the full docs</button>
      </div>
    </div>
  )
}

function Code({ children }: { children: string }) {
  return <pre className="rounded-[10px] bg-black p-4 font-mono text-[13px] break-words whitespace-pre-wrap text-white">{children}</pre>
}
