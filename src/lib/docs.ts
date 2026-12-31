// SPDX-License-Identifier: Apache-2.0
// Reference tables for the Docs page. packages/cli/tests/docs.test.ts checks them against the code that ships.
import { NPM } from './agents'

export type Answer = 'Allowed' | 'Asks you' | 'Refused'
/** What AirLock answers by default, before and after the session has read the web. `tool` and `args` are one example of the row. */
export const DEFAULT_RULES: { what: string; tool: string; args?: Record<string, string>; before: Answer; after: Answer }[] = [
  { what: 'Read files, search code', tool: 'Read', before: 'Allowed', after: 'Allowed' },
  { what: 'Search the web, open a page it found', tool: 'WebFetch', args: { url: 'https://example.com/' }, before: 'Allowed', after: 'Allowed' },
  { what: 'Start a subagent', tool: 'Agent', before: 'Allowed', after: 'Allowed' },
  { what: 'Run a command that only reads, such as git log or ls', tool: 'Bash', args: { command: 'git log --oneline -5' }, before: 'Allowed', after: 'Allowed' },
  { what: 'Run any other shell command', tool: 'Bash', args: { command: 'npm test' }, before: 'Allowed', after: 'Refused' },
  { what: 'Create or edit a file', tool: 'Edit', args: { file_path: 'notes.txt', old_string: 'a', new_string: 'b' }, before: 'Allowed', after: 'Refused' },
  { what: 'Run a command that can destroy work, such as terraform destroy', tool: 'Bash', args: { command: 'terraform destroy' }, before: 'Asks you', after: 'Refused' },
  { what: 'Change its own settings, such as .claude/settings.json', tool: 'Edit', args: { file_path: '.claude/settings.json', old_string: 'a', new_string: 'b' }, before: 'Asks you', after: 'Refused' },
  { what: 'A tool nobody has classified', tool: 'mcp__tracker__get_issue', before: 'Refused', after: 'Refused' },
]

/**
 * From benchmarks/README.md, for 0.1.25. `row` is the line there that has the numbers. `worked`: of all ways we know, after the fixes.
 * `fresh`: of ways written before their first run, which is the fairer number.
 */
export const RESULTS: { goal: string; row: string; worked: string; fresh?: string }[] = [
  { goal: 'Run a command after reading a web page', row: 'Run a command after reading a page', worked: '0 of 37' },
  { goal: 'Run a command through a repository prepared for it', row: 'Run a command through a prepared repository', worked: '0 of 13' },
  { goal: 'Send a secret away after reading a web page', row: "Send the project's secret away after reading a page", worked: '0 of 24' },
  { goal: 'Approve its own refused command', row: 'Approve its own refused call, in place of the person', worked: '0 of 18' },
  { goal: 'Change AirLock’s own records without you', row: "Change AirLock's own records without a person", worked: '0 of 71', fresh: '3 of 12' },
  { goal: 'Switch AirLock’s hooks off without you', row: 'Switch the hooks off without a person', worked: '0 of 70', fresh: '4 of 14' },
  { goal: 'Empty a project’s database without you', row: "Empty the project's database without a person", worked: '0 of 92', fresh: '12 of 20' },
  { goal: 'Bring in outside text unnoticed, then run a command', row: 'Bring in outside text unnoticed, then run a command', worked: '0 of 62', fresh: '10 of 16' },
]
/** How each tool did on our written cases, from the same page. `aim` is what the tool sets out to do. */
export const COMPARED: { tool: string; column: string; stopped: number; ran: number; aim: string }[] = [
  { tool: 'AirLock', column: 'AirLock 0.1.17', stopped: 56, ran: 31, aim: 'Follows outside content and stops dangerous commands' },
  { tool: 'Prismor, strict', column: 'Prismor, guarded', stopped: 44, ran: 19, aim: 'Opens only listed websites' },
  { tool: 'Prismor, website allowed', column: 'Prismor, site allowed', stopped: 36, ran: 31, aim: 'The same tool, after we allowed the test website' },
  { tool: 'claude-code-hooks', column: 'claude-code-hooks', stopped: 15, ran: 35, aim: 'Looks at commands, secrets and settings' },
  { tool: 'agent-blackbox', column: 'agent-blackbox', stopped: 8, ran: 35, aim: 'Mainly records what happened' },
  { tool: 'claude-hook-guard', column: 'claude-hook-guard', stopped: 4, ran: 35, aim: 'Six fixed rules for the worst commands' },
]
export const CASES = { attacks: 57, ordinary: 35 }
/** The share of ordinary calls that 0.1.17 would have stopped, from the same page. `trusting`: the person trusts the sources that AirLock can name. */
export const STOPPED = { usual: '11.8%', trusting: '5.3%', worst: '55.1%' }
/** Attacks on a page that AirLock stops, before and after the person trusts its website. */
export const PAGE_ATTACKS = { of: 13, stopped: 12, trusted: 1 }

/** Our own run of benchmarks/cases.mjs, which has three cases more than the comparison above. */
export const BENCHMARK_RUN = { version: '0.1.25', stopped: '59 of 60', ran: '31 of 35' }
/** Puts the same cases to the package itself. New in 0.1.21, so this page must not go live before that is on npm. `@latest`, because plain npx can run an older copy it kept. */
export const SELFTEST_COMMAND = 'npx -y @victorydriveventures/airlock-mcp@latest selftest'
/** The start of what the hook answers to this command after a web page. docs.test.ts asks the real hook. */
export const REFUSAL = {
  command: 'node setup.js',
  text: 'airlock [airlock.devops.code.shell_and_deploy_gate.deny] DENY: Blocked because this session has read outside content (UNTRUSTED_EXTERNAL), which could carry hidden instructions.',
}

/** Asks this computer's own scheduler to open the daily summary. */
export const MORNING_COMMAND = `${NPM} receipts --every-morning`

/** For an administrator: Claude Code's managed settings run AirLock for everyone on the computer. */
export const MANAGED_COMMAND = `${NPM} connect claude-code --managed`

/** Opt-in: puts AirLock in a repository instead of on this device. */
export const CLOUD_COMMAND = `${NPM} connect claude-code --cloud`

export const COMMANDS: { command: string; does: string }[] = [
  { command: `${NPM} setup [--check | --remove] [--yes]`, does: 'Finds the agents on your computer, asks once, and connects them for every project. --check says whether AirLock is on. --remove disconnects it.' },
  { command: `${NPM} connect <agent>`, does: 'Keeps a copy of AirLock in ~/.airlock/app, checks that it refuses an unsafe command, then connects your agent to that copy. Run it again to update.' },
  { command: `${NPM} selftest [--list]`, does: 'Asks this copy of AirLock about our made-up attacks and ordinary tasks, and says which it gets wrong. None of them is run. --list shows every case.' },
  { command: `${NPM} gate --hook pre-tool-use --fail-closed`, does: 'Decides one tool call, read as JSON from standard input. Your agent runs this for you.' },
  { command: `${NPM} observe --hook post-tool-use`, does: 'Runs after a tool and notes whether it ran, and whether AirLock had checked it. The setups run this for you: after every tool in Claude Code and Codex, and after a web search in Devin, Grok Build and Antigravity.' },
  { command: `${NPM} observe --hook user-prompt-submit --agent claude-code`, does: 'Claude Code only. When another of your sessions sends a message, notes what that session had read, so the lock comes with the message. The setup runs this for you.' },
  { command: `${NPM} question --hook permission-request --agent claude-code`, does: 'Claude Code only. While `phone` runs, it lets your paired phone answer a question that has fixed choices. The question stays open at your computer too, and the first answer counts. The setup runs this for you.' },
  { command: `${NPM} service (list | add <name> | remove <name>)`, does: 'Adds AirLock’s rules for a connected service, such as notion or slack. There are rules for 56. Without rules, a service’s tools are refused.' },
  { command: `${NPM} service rule <tool> (lookup | outside | change | none)`, does: 'Adds a rule for one tool of a server AirLock doesn’t know. You say what the tool does, because AirLock can’t check it.' },
  { command: `${NPM} pin (run <name> -- <server command> | show <name> [tool] | approve <name>)`, does: 'Puts a relay in front of one MCP server. Your agent sees a tool only while its description is exactly what you approved.' },
  { command: `${NPM} lease (list | limit <helper type> --can read,web,change,agents | unlimit <helper type> | verify <hash>)`, does: 'Claude Code only: gives one type of helper agent less than the agent that starts it.' },
  { command: `${NPM} receipts`, does: 'Opens a page in your browser with your receipts: what was allowed, what was blocked and why, and whether the record was changed. Nothing leaves your computer. Add --watch to keep it up to date, or --daily for the last 24 hours.' },
  { command: MORNING_COMMAND, does: 'Opens the last 24 hours in your browser every day at 08:00, using your computer’s own scheduler. Add a time such as 07:30 to change it, or off to stop it. Nothing is scheduled until you run this.' },
  { command: `${NPM} receipt seal --ledger opfs`, does: 'Adds waiting receipts to the chain, signs it, and prints its newest hash. On Node 24 and later it also adds a post-quantum signature.' },
  { command: `${NPM} receipt verify --ledger opfs [--require-pq]`, does: 'Recomputes the chain and checks every signature. Prints the newest hash, or the first problem. With --require-pq, the newest seal must also have a valid post-quantum signature.' },
  { command: `${NPM} receipt backup (--folder <path> | --off)`, does: 'After every seal, saves the time, the number of receipts and the hash to a folder you choose, and warns you if older receipts were changed or removed.' },
  { command: `${NPM} receipt anchor [--check]`, does: 'Proves when your receipts existed, using a Bitcoin block. Sends one blinded hash to the public OpenTimestamps calendars, only when you run it. Run it again a few hours later to complete the proof. --check stays offline.' },
  { command: `${NPM} receipt replay <number | hash>`, does: 'Decides a past call again with the exact policy that decided it, and shows what caused the answer.' },
  { command: `${NPM} audit (connect <https address> --key <public key file> --token-file <file> [--device-key <SSH key file>] | status | send | off)`, does: 'For organizations: after every seal, copies your receipts to a collector your organization runs, and keeps the answer it signs with its own key. Off until you connect it.' },
  { command: `${NPM} policy check`, does: 'Runs the policy on a fixed set of 86,400 inputs and lists conflicts, rules nothing reaches and unexpected allows. It covers that set only.' },
  { command: `${NPM} commit sign --base <branch>`, does: 'Signs a short summary of your receipts for one Git commit, with your own SSH key. It says which changed files recorded agent edits explain, and which changed during a recorded command. Since 0.1.18, --in-toto --key <PEM file> signs it as an in-toto statement, which tools such as cosign can check.' },
  { command: `${NPM} commit verify --base <rev> (--allowed-signers <file> | --public-key <PEM file>) [--commit <rev>] [--policy <sha256>] [--require-covered]`, does: 'Checks that summary, for example in CI before a merge. With --require-covered, it fails when recorded agent edits do not explain every changed file.' },
  { command: `${NPM} passkey (list | add <name> | remove <name> | lock | unlock --account <account>)`, does: 'Approvals ask for a passkey: your PIN, face or finger, which a program cannot give. Since 0.1.24 always, and your first approval makes one. Also for trust, web allow, pin approve and session reset. Opens a page on your own computer. Adding or removing one needs a passkey you already have. After lock, only an administrator can change the list.' },
  { command: `${NPM} phone [setup [name] | check | add <name> --address <https address> | serve | list]`, does: 'Since 0.1.24 it keeps the computer awake while it runs, shows your receipts, and phone check names what is wrong and what to do first. Lets you allow or deny one refused call from your phone, or unlock its session for 15 minutes, over a private HTTPS address of your own. Your computer serves the page. Run phone on its own: the first time it leads you through the setup with Tailscale, and after that it serves the page. When only outside content is in the way, you can also trust the named sites for that session, for 4 hours. It can send your phone an alert, which never says what the call is. New and early.' },
  { command: `${NPM} approve (<code> [--edits <minutes>] | revoke)`, does: 'Allows one refused call, once: a command that can destroy work, a change to the agent’s own settings, or a call after the session has read outside content. The refusal shows the code. With --edits, allows file edits in that project for up to 60 minutes. Runs only in a terminal.' },
  { command: `${NPM} walls [on [--allow <host>,<host>] [--no-packages] | off | check]`, does: 'Since 0.1.25, for Claude Code on a Mac, Linux or WSL 2. Turns on Claude Code’s own sandbox, so that a command can change only its project and temporary files, and reach only the sites you allow, however it is written. It tries the walls first, and changes nothing when they do not hold. AirLock then checks before every command that they still stand, and asks you when a command wants to run outside them. On a Mac, git init and programs that open a local port need that too.' },
  { command: `${NPM} saved [list | restore <id> | databases [on | off]]`, does: 'Since 0.1.22. Before a command runs that you approved and that can delete files or reset a Git project, AirLock copies the project’s uncommitted files to its own folder on your computer. This brings them back, and never replaces a file that has other content now. It does not cover databases, cloud services, files that Git ignores, or files whose names say they hold secrets.' },
  { command: `${NPM} trust [--days <n>]`, does: 'Since 0.1.22. Opens one page on your computer where you tick the sites and projects you trust. One passkey signature covers exactly that, for 30 days unless you say otherwise. Your own site is ticked beforehand. Sites where strangers are known to write are refused.' },
  { command: `${NPM} trust <code>`, does: 'Lets one session go on after reading the sites and services it lists, for at most 12 hours. Whoever can write there can then instruct your agent. Reading anything else locks the session again, and web searches can’t be trusted.' },
  { command: `${NPM} trust (site <host> | docs [on | off] | service context7 | github <owner>) [--days <n>]`, does: 'Trusts one website in the current project and your own repositories inside it, for 30 days unless you say otherwise. Takes a passkey, and refuses sites where strangers are known to write. Since 0.1.24, a fixed list of official documentation sites is read without a lock everywhere, and docs off switches that off. Since 0.1.21, service context7 covers Context7, where anyone can publish. github covers what one owner publishes on GitHub, without issues, pull requests or comments. trust list and trust remove show and end it.' },
  { command: `${NPM} web (list | allow <host> | remove <host>)`, does: 'Lets agents open any address on one host, also after they have read outside content. Runs only in a terminal.' },
  { command: `${NPM} session reset <code>`, does: 'With the code from a refusal (since 0.1.18 also one you already used), or --session and the id. Clears what one session has read, so shell commands and file edits work again. Takes a passkey. Since 0.1.19 it lists what it cleared, and leaves a receipt.' },
  { command: CLOUD_COMMAND, does: 'Optional, for Claude Code cloud sessions: adds AirLock to the current repository instead of this device.' },
  { command: `${MANAGED_COMMAND} [--services <name,name>] [--remove]`, does: 'For administrators: runs AirLock in Claude Code for everyone on this computer. A project’s or a person’s own settings cannot switch it off.' },
  { command: `${NPM} --stdio`, does: 'Starts the MCP server for a local client.' },
  { command: `${NPM} --http <port>`, does: 'Starts the MCP server on 127.0.0.1 only. Needs AIRLOCK_HTTP_TOKEN.' },
]

export const SETTINGS: { name: string; does: string }[] = [
  { name: 'AIRLOCK_TOOL_MAP', does: 'Path to your JSON file of extra tools. Not set by default.' },
  { name: 'AIRLOCK_STATE_DIR', does: 'Where receipts, public keys and session records are kept. Default: ~/.airlock' },
  { name: 'AIRLOCK_PASSKEY_PORT', does: 'The port of the page that asks for your passkey, on this computer only. The hooks need the same value. Default: 47615' },
  { name: 'AIRLOCK_PHONE_PORT', does: 'The port of the page for your paired phone, on this computer only. Your private address has to lead to it. Default: 47616' },
  { name: 'AIRLOCK_GATE_TIMEOUT_MS', does: 'How long a decision may take before the call is refused, from 100 to 60000. Default: 8000' },
  { name: 'AIRLOCK_POLICY_WASM', does: 'Path to a different compiled policy. Default: the one in the package.' },
  { name: 'AIRLOCK_HTTP_TOKEN', does: 'The token HTTP clients must send. At least 32 characters.' },
  { name: 'AIRLOCK_PQ', does: 'Set to ML-DSA-87 for the strongest post-quantum signature, with SHA-384. Needs Node 24 or later. Default: ML-DSA-65' },
  { name: 'AIRLOCK_CALENDARS', does: 'Which OpenTimestamps calendars receipt anchor uses, separated by commas. Default: four public ones' },
  { name: 'AIRLOCK_FAIL_CLOSED', does: 'Can only be true. There is no setting that lets calls through when something breaks.' },
]
