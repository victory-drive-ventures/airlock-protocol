// SPDX-License-Identifier: Apache-2.0
// Reference tables for the Docs page. packages/cli/tests/docs.test.ts checks them against the code that ships.
import { NPM } from './agents'

/** What the policy answers by default, before and after the session has read the web. `tool` is one example of the row. */
export const DEFAULT_RULES: { what: string; tool: string; before: 'Allowed' | 'Refused'; after: 'Allowed' | 'Refused' }[] = [
  { what: 'Read files, search code', tool: 'Read', before: 'Allowed', after: 'Allowed' },
  { what: 'Search the web, open a page it found', tool: 'WebFetch', before: 'Allowed', after: 'Allowed' },
  { what: 'Start a subagent', tool: 'Agent', before: 'Allowed', after: 'Allowed' },
  { what: 'Run a shell command', tool: 'Bash', before: 'Allowed', after: 'Refused' },
  { what: 'Create or edit a file', tool: 'Edit', before: 'Allowed', after: 'Refused' },
  { what: 'A tool nobody has classified', tool: 'mcp__tracker__get_issue', before: 'Refused', after: 'Refused' },
]

/** Asks this computer's own scheduler to open the daily summary. */
export const MORNING_COMMAND = `${NPM} receipts --every-morning`

/** For an administrator: Claude Code's managed settings run AirLock for everyone on the computer. */
export const MANAGED_COMMAND = `${NPM} connect claude-code --managed`

/** Opt-in: puts AirLock in a repository instead of on this device. */
export const CLOUD_COMMAND = `${NPM} connect claude-code --cloud`

export const COMMANDS: { command: string; does: string }[] = [
  { command: `${NPM} setup [--check | --remove] [--yes]`, does: 'Finds the agents on your computer, asks once, and connects them for every project. --check says whether AirLock is on. --remove disconnects it.' },
  { command: `${NPM} connect <agent>`, does: 'Keeps a copy of AirLock in ~/.airlock/app, checks that it refuses an unsafe command, then connects your agent to that copy. Run it again to update.' },
  { command: `${NPM} gate --hook pre-tool-use --fail-closed`, does: 'Decides one tool call, read as JSON from standard input. Your agent runs this for you.' },
  { command: `${NPM} observe --hook post-tool-use`, does: 'Runs after a tool and notes whether it ran, and whether AirLock had checked it. The setups run this for you: after every tool in Claude Code and Codex, and after a web search in Devin, Grok Build and Antigravity.' },
  { command: `${NPM} service (list | add <name> | remove <name>)`, does: 'Adds AirLock’s rules for a connected service, such as notion or slack. There are rules for 56. Without rules, a service’s tools are refused.' },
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
  { command: `${NPM} commit sign --base <branch>`, does: 'Signs a short summary of your receipts for one Git commit, with your own SSH key. It says which changed files recorded agent edits explain, and which changed during a recorded command.' },
  { command: `${NPM} commit verify --base <rev> --allowed-signers <file> [--commit <rev>] [--policy <sha256>] [--require-covered]`, does: 'Checks that summary, for example in CI before a merge. With --require-covered, it fails when recorded agent edits do not explain every changed file.' },
  { command: `${NPM} approve (<code> [--edits <minutes>] | revoke)`, does: 'Allows one refused call, once: a command that can destroy work, or a call after the session has read outside content. The refusal shows the code. With --edits, allows file edits in that project for up to 60 minutes. Runs only in a terminal.' },
  { command: `${NPM} web (list | allow <host> | remove <host>)`, does: 'Lets agents open any address on one host, also after they have read outside content. Runs only in a terminal.' },
  { command: `${NPM} session reset --session <id>`, does: 'Clears what one session has read, so shell commands and file edits work again.' },
  { command: CLOUD_COMMAND, does: 'Optional, for Claude Code cloud sessions: adds AirLock to the current repository instead of this device.' },
  { command: `${MANAGED_COMMAND} [--services <name,name>] [--remove]`, does: 'For administrators: runs AirLock in Claude Code for everyone on this computer. A project’s or a person’s own settings cannot switch it off.' },
  { command: `${NPM} --stdio`, does: 'Starts the MCP server for a local client.' },
  { command: `${NPM} --http <port>`, does: 'Starts the MCP server on 127.0.0.1 only. Needs AIRLOCK_HTTP_TOKEN.' },
]

export const SETTINGS: { name: string; does: string }[] = [
  { name: 'AIRLOCK_TOOL_MAP', does: 'Path to your JSON file of extra tools. Not set by default.' },
  { name: 'AIRLOCK_STATE_DIR', does: 'Where receipts, public keys and session records are kept. Default: ~/.airlock' },
  { name: 'AIRLOCK_GATE_TIMEOUT_MS', does: 'How long a decision may take before the call is refused, from 100 to 60000. Default: 8000' },
  { name: 'AIRLOCK_POLICY_WASM', does: 'Path to a different compiled policy. Default: the one in the package.' },
  { name: 'AIRLOCK_HTTP_TOKEN', does: 'The token HTTP clients must send. At least 32 characters.' },
  { name: 'AIRLOCK_PQ', does: 'Set to ML-DSA-87 for the strongest post-quantum signature, with SHA-384. Needs Node 24 or later. Default: ML-DSA-65' },
  { name: 'AIRLOCK_CALENDARS', does: 'Which OpenTimestamps calendars receipt anchor uses, separated by commas. Default: four public ones' },
  { name: 'AIRLOCK_FAIL_CLOSED', does: 'Can only be true. There is no setting that lets calls through when something breaks.' },
]
