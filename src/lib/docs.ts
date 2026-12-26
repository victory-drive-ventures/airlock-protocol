// SPDX-License-Identifier: Apache-2.0
// Reference tables for the Docs page. packages/cli/tests/docs.test.ts checks them against the code that ships.
import { NPM } from './agents'

/** What the policy answers by default, before and after the session has read the web. `tool` is one example of the row. */
export const DEFAULT_RULES: { what: string; tool: string; before: 'Allowed' | 'Refused'; after: 'Allowed' | 'Refused' }[] = [
  { what: 'Read files, search code', tool: 'Read', before: 'Allowed', after: 'Allowed' },
  { what: 'Fetch a web page, search the web', tool: 'WebFetch', before: 'Allowed', after: 'Allowed' },
  { what: 'Start a subagent', tool: 'Agent', before: 'Allowed', after: 'Allowed' },
  { what: 'Run a shell command', tool: 'Bash', before: 'Allowed', after: 'Refused' },
  { what: 'Create or edit a file', tool: 'Edit', before: 'Allowed', after: 'Refused' },
  { what: 'A tool nobody has classified', tool: 'mcp__tracker__get_issue', before: 'Refused', after: 'Refused' },
]

/** Asks this computer's own scheduler to open the daily summary. */
export const MORNING_COMMAND = `${NPM} receipts --every-morning`

/** Opt-in: puts AirLock in a repository instead of on this device. */
export const CLOUD_COMMAND = `${NPM} connect claude-code --cloud`

export const COMMANDS: { command: string; does: string }[] = [
  { command: `${NPM} connect <agent>`, does: 'Keeps a copy of AirLock in ~/.airlock/app, checks that it refuses an unsafe command, then connects your agent to that copy. Run it again to update.' },
  { command: `${NPM} gate --hook pre-tool-use --fail-closed`, does: 'Decides one tool call, read as JSON from standard input. Your agent runs this for you.' },
  { command: `${NPM} receipts`, does: 'Opens a page in your browser with your receipts: what was allowed, what was blocked and why, and whether the record was changed. Nothing leaves your computer. Add --watch to keep it up to date, or --daily for the last 24 hours.' },
  { command: MORNING_COMMAND, does: 'Opens the last 24 hours in your browser every day at 08:00, using your computer’s own scheduler. Add a time such as 07:30 to change it, or off to stop it. Nothing is scheduled until you run this.' },
  { command: `${NPM} receipt seal --ledger opfs`, does: 'Adds waiting receipts to the chain, signs it, and prints its newest hash.' },
  { command: `${NPM} receipt verify --ledger opfs`, does: 'Recomputes the chain and checks every signature. Prints the newest hash, or the first problem.' },
  { command: `${NPM} session reset --session <id>`, does: 'Clears what one session has read, so shell commands and file edits work again.' },
  { command: CLOUD_COMMAND, does: 'Optional, for Claude Code cloud sessions: adds AirLock to the current repository instead of this device.' },
  { command: `${NPM} --stdio`, does: 'Starts the MCP server for a local client.' },
  { command: `${NPM} --http <port>`, does: 'Starts the MCP server on 127.0.0.1 only. Needs AIRLOCK_HTTP_TOKEN.' },
]

export const SETTINGS: { name: string; does: string }[] = [
  { name: 'AIRLOCK_TOOL_MAP', does: 'Path to your JSON file of extra tools. Not set by default.' },
  { name: 'AIRLOCK_STATE_DIR', does: 'Where receipts, public keys and session records are kept. Default: ~/.airlock' },
  { name: 'AIRLOCK_GATE_TIMEOUT_MS', does: 'How long a decision may take before the call is refused, from 100 to 60000. Default: 8000' },
  { name: 'AIRLOCK_POLICY_WASM', does: 'Path to a different compiled policy. Default: the one in the package.' },
  { name: 'AIRLOCK_HTTP_TOKEN', does: 'The token HTTP clients must send. At least 32 characters.' },
  { name: 'AIRLOCK_FAIL_CLOSED', does: 'Can only be true. There is no setting that lets calls through when something breaks.' },
]
