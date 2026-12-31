// SPDX-License-Identifier: Apache-2.0
import { useEffect, type ReactNode } from 'react'
import { COMMANDS, DEFAULT_RULES, RESULTS, PAGE_ATTACKS, SETTINGS, STOPPED, type Answer } from '../lib/docs'
import { SERVICES } from '../lib/services'
import { ViewHeading } from './ViewHeading'

const DOC_TOPICS = [
  { id: 'how', title: 'How it works' },
  { id: 'rules', title: 'Default rules' },
  { id: 'commands', title: 'Commands' },
  { id: 'settings', title: 'Settings' },
  { id: 'tools', title: 'Your own tools' },
  { id: 'mcp-server', title: 'MCP server' },
  { id: 'wire', title: 'Wire format' },
  { id: 'receipts', title: 'Receipts' },
  { id: 'results', title: 'Test results' },
  { id: 'limits', title: 'Limits and trust' },
] as const
export type DocTopic = (typeof DOC_TOPICS)[number]['id']

const REFUSAL = `{
  "jsonrpc": "2.0",
  "id": 2,
  "error": {
    "code": -32001,
    "message": "Airlock: DENY -- default_deny_unmatched_action",
    "data": {
      "allow": false,
      "status": "DENY",
      "reason": "default_deny_unmatched_action",
      "reason_code": "airlock.default_deny_unmatched_action",
      "blast_radius": "HIGH",
      "output_taint_lineage": [],
      "receipt": { "v": 1, "rid": "d442f39d…", "dec": "D", "sig": "0j6hKUp0…", "kid": "xhbG-yHQ…" }
    }
  }
}`

const BODY: Record<DocTopic, (go: { guide: () => void; connect: () => void; receipts: () => void }) => ReactNode> = {
  how: ({ connect }) => <>
    <p>Your agent asks AirLock before it uses a tool. AirLock checks the call against a written policy on your computer and gives one of three answers:</p>
    <ul>
      <li><strong>Allow:</strong> the call goes ahead.</li>
      <li><strong>Deny:</strong> the call is refused, with the reason.</li>
      <li><strong>Challenge:</strong> the call needs extra proof, such as a person’s approval. In your agent, the call is held until you run <code>approve</code> in your own terminal.</li>
    </ul>
    <p>Every answer becomes a signed receipt. The proxy signs it before it forwards the call. The agent hooks save it before the call runs, and sign when the agent’s turn ends. The policy is written in Rego and compiled to WebAssembly. No AI model takes part, so the same request always gets the same answer.</p>
    <p>AirLock also remembers where data came from. Once a session has read the web, it is marked as holding untrusted content, and riskier calls are refused until you start a new session or clear it. Commands that only read local files or Git’s history still run.</p>
    <Go onClick={connect}>Connect your agent</Go>
  </>,
  rules: () => <>
    <p>What AirLock answers. “After” means after the session has read anything from the web. “Asks you” means the call waits until you approve it in your own terminal. You can approve many of the calls refused after reading the web too, one at a time.</p>
    <Table head={['The agent wants to', 'Before', 'After']} rows={DEFAULT_RULES.map((r) => [r.what, <Verdict key="b">{r.before}</Verdict>, <Verdict key="a">{r.after}</Verdict>])} />
    <p>Tool names differ between agents. AirLock knows the built-in ones for all six agents on the Connect page. Anything else counts as unclassified, unless you added rules for it under Your own tools.</p>
    <p><strong>Claude in Chrome</strong> has built-in rules. The agent can open and read pages. After that, clicking, typing and uploading are refused, unless you approve them one at a time.</p>
  </>,
  commands: () => <>
    <p>You need Node.js 20.19 or newer.</p>
    <Terms rows={COMMANDS.map((c) => [c.command, c.does])} />
    <h4>Exit codes for gate</h4>
    <ul>
      <li><code>0</code> means allowed. Nothing is printed.</li>
      <li><code>2</code> means refused. That includes bad input, a timeout, a policy error and a receipt that couldn’t be saved. The rule and the reason go to standard error.</li>
    </ul>
    <p>Some agents treat a failing hook as broken and carry on. For those, <code>--output agent-plugins</code> exits with <code>0</code> and prints a <code>deny</code> answer instead.</p>
  </>,
  settings: () => <>
    <p>Set these as environment variables where your agent starts. All are optional, except the token when you use HTTP.</p>
    <Terms rows={SETTINGS.map((s) => [s.name, s.does])} />
  </>,
  tools: () => <>
    <p>AirLock refuses a connected service’s tools until you add its rules. It has rules for {SERVICES.length} services, such as Notion and Slack. {SERVICES.filter((s) => !s.tested).length} of them haven’t been tested live yet:</p>
    <Code>npx @victorydriveventures/airlock-mcp service add notion</Code>
    <p>Since 0.1.17, <code>service add --found</code> does this for every MCP server your agents already have, in all projects.</p>
    <p>Run <code>service list</code> to see them all. Name the server in your agent exactly as in that list, because the rules go by its name. They were tested in Claude Code only.</p>
    <h4>A tool that isn’t on the list</h4>
    <p>Say what kind of action it is. Save this as a JSON file and set <code>AIRLOCK_TOOL_MAP</code> to its path:</p>
    <Code>{`{
  "mcp__tracker__get_issue": {
    "action": "mcp.browser.extract_dom",
    "taint_lineage": []
  }
}`}</Code>
    <ul>
      <li><strong>The name</strong> must match what your agent calls the tool. In Claude Code that is <code>mcp__server__tool</code>.</li>
      <li><strong>action</strong> is the policy rule to apply. This one treats the tool like reading a web page, which is right for anything that returns text other people wrote.</li>
      <li><strong>taint_lineage</strong> labels the data the tool handles. Leave it empty if you aren’t sure.</li>
    </ul>
    <p>A mistake in this file refuses every call until you fix it. Your entries replace the built-in ones, so check them carefully. While <code>AIRLOCK_TOOL_MAP</code> is set, rules added with <code>service add</code> are ignored.</p>
    <h4>When a server changes its tools</h4>
    <p>An MCP server can change a tool’s description after you start to trust it. <code>pin run</code> puts a relay in front of one server and holds back every tool you haven’t approved, or that has changed since. A pinned server still needs rules as well.</p>
  </>,
  'mcp-server': () => <>
    <p>The MCP server lets an agent ask what the policy would say. <strong>It blocks nothing.</strong> Blocking is done by the hook that <code>connect</code> sets up.</p>
    <Terms rows={[
      ['airlock_check', 'Takes a tool name, its input and a session ID. Returns the decision with a signed receipt, and doesn’t run the tool.'],
      ['airlock_ledger_verify', 'Recomputes the receipt chain and checks every signature.'],
    ]} />
    <p>It supports MCP version <code>2026-07-28</code>, plus three older versions over <code>--stdio</code>. Over HTTP, the address is <code>http://127.0.0.1:&lt;port&gt;/mcp</code> and every request needs the header <code>Authorization: Bearer &lt;token&gt;</code>.</p>
  </>,
  wire: () => <>
    <p><a href="https://github.com/victory-drive-ventures/airlock-protocol/blob/main/AIRLOCK-WIRE-v1.md">AIRLOCK-WIRE-v1</a> is the open specification for carrying a decision over MCP or HTTP. The full text is on GitHub. In MCP, an allowed call returns its decision in <code>_meta.airlock</code>. A refused call returns error <code>-32001</code>:</p>
    <Code>{REFUSAL}</Code>
    <p>This is real output, with the receipt shortened. Use <code>reason_code</code> in your own code, and show <code>reason</code> to people.</p>
    <h4>HTTP headers</h4>
    <Terms rows={[
      ['Airlock-Decision', 'ALLOW, DENY or CHALLENGE_REQUIRED. A denial has status 403, and a challenge has status 401.'],
      ['Airlock-Reason-Code', 'The same stable code as reason_code.'],
      ['Airlock-Blast-Radius', 'How much harm the call could do, from NONE to CRITICAL.'],
      ['Airlock-Taint-Lineage', 'Labels for where the data came from, separated by commas.'],
      ['Airlock-Receipt-Id', 'SHA-256 hash of the full receipt.'],
      ['Airlock-Receipt-Sig', 'ECDSA P-256 signature over the full receipt.'],
      ['Airlock-Key-Thumbprint', 'Which public key checks the signature.'],
    ]} />
  </>,
  receipts: ({ guide, receipts }) => <>
    <p>To read them, run <code>npx @victorydriveventures/airlock-mcp receipts</code>. It opens AirReceipts, a page on your computer that repeats every check below and explains each block. From version 0.1.4, a receipt also says which agent asked. Add <code>--every-morning</code> once to have the last 24 hours open each day.</p>
    <Go onClick={receipts}>See AirReceipts</Go>
    <p>Each decision is saved in <code>~/.airlock</code> before your agent gets its answer. Sealing adds the waiting receipts to a chain, where each one includes the hash of the one before, and signs the result.</p>
    <ul>
      <li><strong>What it shows:</strong> changing a sealed receipt, or removing one from the middle, makes the check fail.</li>
      <li><strong>What it can’t show:</strong> someone using your computer account could delete receipts that aren’t sealed yet, or replace the whole folder.</li>
      <li><strong>How to cover that:</strong> keep the hash that <code>receipt seal</code> prints somewhere that account can’t change, or let <code>receipt backup --folder</code> save it after every seal. Use a folder that keeps old versions.</li>
    </ul>
    <p><strong>Why was this refused?</strong> <code>receipt replay 12</code> decides receipt 12 again with the same policy, and shows whether something the session read earlier caused the answer.</p>
    <p>Each seal uses a new private key that is never saved. Only the public key is kept, for checking.</p>
    <Go onClick={guide}>Quick answers in the Guide</Go>
    <p><strong>What a receipt leaves out:</strong> the command itself, its contents and the person’s name. It records the tool and the decision. The agent’s name comes from its AirLock setup, so treat it as a label, not proof of identity.</p>
  </>,
  results: () => <>
    <p>We attacked version 0.1.25 ourselves. A script tried many ways to reach each goal, and this is how many worked. Zero is best, and an attacker needs only one. Go by the new tricks: we wrote those before we ran them, and closed them afterwards.</p>
    <Table head={['The attacker tries to', 'New tricks, first try', 'All we know, now']} rows={RESULTS.map((r) => [r.goal, r.fresh ?? 'None added', <span key="w" className={`rounded-[6px] px-2 py-1 text-[13px] font-medium whitespace-nowrap text-white ${r.worked.startsWith('0 ') ? 'bg-forest' : 'bg-red-600'}`}>{r.worked}</span>])} />
    <p><strong>What gets through:</strong> a program that works out while it runs which file it changes or which address it opens. AirLock reads commands, and only a sandbox can close that. For Claude Code on a Mac, Linux or WSL 2, <code>walls on</code> turns one on. On Linux and on a Mac it held back all 15 ways we tried. On a Mac it also blocks <code>git init</code> and programs that open a local port, such as a dev server, unless you let them run outside.</p>
    <p><strong>How often it gets in the way:</strong> we replayed one developer’s past Claude Code sessions. AirLock would have stopped {STOPPED.usual} of the calls if they started a new session after each stop caused by outside content, and {STOPPED.worst} if they never did. If they trusted every source AirLock could name, it would have been {STOPPED.trusting}. But text from a trusted source can then instruct the agent: AirLock stopped {PAGE_ATTACKS.trusted} of {PAGE_ATTACKS.of} attacks on a trusted page, instead of {PAGE_ATTACKS.stopped}. Your numbers will differ.</p>
    <p>Nobody outside the project has checked these results yet, and we fixed some of the ways after finding them with this same test. <a href="https://github.com/victory-drive-ventures/airlock-protocol/blob/main/benchmarks/README.md">The full results</a> also cover four other tools and what happens when a hook fails, with the scripts to run it yourself. To check AirLock’s records with a short program that shares no code with it, use the <a href="https://github.com/victory-drive-ventures/airlock-protocol/blob/main/verification/README.md">verification pack</a>.</p>
  </>,
  limits: () => <>
    <ul>
      <li><strong>Your agent enforces the answer.</strong> AirLock is a guardrail, not a sandbox. If an agent skips its hooks, AirLock can’t stop it. In some agents, a hook that fails to run lets the call through; the Connect page says which.</li>
      <li><strong>A project can switch it off.</strong> In Claude Code, the settings file inside a project can turn hooks off or replace AirLock’s rules. AirLock asks you before the agent changes that file, but not when it comes with the project. Before you open one that someone else made, read its <code>.claude/settings.json</code>. An administrator can close this gap for a whole computer: see “For IT teams” on the Connect page.</li>
      <li><strong>It reads commands as text.</strong> A command that downloads a page marks the session, like opening it does. A command put together while it runs doesn’t, nor does a program that was already in your project.</li>
      <li><strong>It finds dangerous commands with a list.</strong> So it misses some, such as a Python script that works out which folder to delete while it runs.</li>
      <li><strong>It treats most local files as trusted.</strong> Since 0.1.17, files in a repository the session itself cloned, and the README of an installed package, count as outside content. For other files that someone else wrote, it records what it would have blocked, but blocks nothing yet.</li>
      <li><strong>It trusts proofs checked elsewhere.</strong> The policy takes an attestation as already verified. The software that calls it has to do that check.</li>
      <li><strong>Command-line agents only.</strong> Desktop apps aren’t supported.</li>
    </ul>
    <p>Found a security problem? Please <a href="https://github.com/victory-drive-ventures/airlock-protocol/security/policy">report it privately</a>.</p>
    <p>Patent pending. The specification and reference SDK are licensed under Apache-2.0. The package is <a href="https://www.npmjs.com/package/@victorydriveventures/airlock-mcp">on npm</a>, and its source is <a href="https://github.com/victory-drive-ventures/airlock-protocol">on GitHub</a>, with a script that <a href="https://github.com/victory-drive-ventures/airlock-protocol/blob/main/RELEASES.md">rebuilds each version and compares it with npm</a>.</p>
  </>,
}

export function DocsPanel({ topic, onTopic, onGuide, onConnect, onReceipts }: { topic: DocTopic | null; onTopic: (id: DocTopic) => void; onGuide: () => void; onConnect: () => void; onReceipts: () => void }) {
  // A shared link opens at its section.
  useEffect(() => {
    if (topic) show(topic)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <div className="flex flex-col gap-8">
      <ViewHeading kicker="Docs" title={<>How AirLock works, <em className="signature">in detail.</em></>}>
        Rules, commands, settings and formats for the package you connect to your agent.
      </ViewHeading>
      <div className="grid items-start gap-6 lg:grid-cols-[13rem_minmax(0,1fr)]">
        <nav aria-label="Docs contents" className="lg:sticky lg:top-32">
          <ul className="flex flex-wrap gap-1 lg:flex-col">
            {DOC_TOPICS.map((t) => (
              <li key={t.id}>
                <button type="button" onClick={() => { onTopic(t.id); show(t.id) }} className="rounded-[10px] px-3 py-2 text-left text-[15px] text-zinc-300 hover:bg-white hover:text-black">{t.title}</button>
              </li>
            ))}
          </ul>
        </nav>
        <div className="flex min-w-0 flex-col gap-3">
          {DOC_TOPICS.map((t) => (
            <section key={t.id} aria-labelledby={`docs-${t.id}`} className="min-w-0 rounded-[10px] bg-white p-6 text-black sm:p-8">
              <h3 id={`docs-${t.id}`} tabIndex={-1} className="scroll-mt-36 text-[26px] leading-tight font-medium tracking-[-0.02em] outline-none">{t.title}</h3>
              <div className="mt-4 flex max-w-[46rem] flex-col gap-4 text-[16px] leading-normal [&_a]:underline [&_code]:font-mono [&_code]:text-[0.9em] [&_code]:break-words [&_h4]:mt-2 [&_h4]:text-[18px] [&_h4]:font-medium [&_strong]:font-medium [&_ul]:flex [&_ul]:flex-col [&_ul]:gap-2">{BODY[t.id]({ guide: onGuide, connect: onConnect, receipts: onReceipts })}</div>
            </section>
          ))}
        </div>
      </div>
    </div>
  )
}

/** Moves the page and keyboard focus to a section. */
function show(id: DocTopic) {
  const title = document.getElementById(`docs-${id}`)
  title?.focus({ preventScroll: true })
  title?.scrollIntoView({ block: 'start' })
}

function Verdict({ children }: { children: Answer }) {
  return <span className={`rounded-[6px] px-2 py-1 text-[13px] font-medium whitespace-nowrap text-white ${{ Allowed: 'bg-forest', 'Asks you': 'bg-black', Refused: 'bg-red-600' }[children]}`}>{children}</span>
}

function Table({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <table className="w-full border-collapse text-left text-[15px]">
      <thead><tr>{head.map((h) => <th key={h} scope="col" className="border-b border-black py-2 pr-3 font-medium">{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className="border-b border-black/15 py-2.5 pr-3 align-top">{c}</td>)}</tr>)}</tbody>
    </table>
  )
}

function Terms({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="flex flex-col">
      {rows.map(([term, does]) => (
        <div key={term} className="flex flex-col gap-1 border-t border-black/15 py-3">
          <dt><code>{term}</code></dt>
          <dd>{does}</dd>
        </div>
      ))}
    </dl>
  )
}

function Code({ children }: { children: string }) {
  return <pre className="rounded-[10px] bg-black p-4 font-mono text-[13px] break-words whitespace-pre-wrap text-white">{children}</pre>
}

function Go({ onClick, children }: { onClick: () => void; children: string }) {
  return <button type="button" onClick={onClick} className="self-start rounded-[10px] bg-forest px-5 py-3 text-[15px] font-medium text-white hover:bg-black">{children}</button>
}
