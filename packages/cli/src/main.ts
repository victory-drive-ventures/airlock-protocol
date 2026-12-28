// SPDX-License-Identifier: Apache-2.0
// The command contract. @victorydriveventures/airlock-mcp and the hooks inside the plugins dispatch here.
import { ASK_MINUTES, runApprove, runWeb } from './approve'
import { runAudit } from './audit'
import { runCommit } from './commit'
import { runGate, sessionKey } from './gate'
import { err, out } from './io'
import { runLease } from './lease'
import { runObserve } from './observe'
import { confirmed, hasPasskeys, runPasskey } from './passkey'
import { runPin } from './pin'
import { runPolicy } from './policycheck'
import { runReceipt } from './seal'
import { runService } from './service'
import { clearTaint, readAsk, readTaint, rootOf } from './state'
import { runTrust } from './trust'

export const USAGE = `Usage:
  airlock gate --hook pre-tool-use --fail-closed [--output exit-code|agent-plugins|copilot] [--agent name] [--map tools.json] [--policy policy.wasm]
  airlock observe --hook post-tool-use [--agent name]
  airlock observe --hook user-prompt-submit --agent claude-code
  airlock receipt seal --ledger opfs [--output exit-code|agent-plugins]
  airlock receipt verify --ledger opfs [--require-pq]
  airlock receipt backup (--folder <path> | --off)
  airlock receipt anchor [--check]
  airlock receipt replay <number | hash>
  airlock audit (connect <https address> --key <public key file> --token-file <file> [--device-key <SSH key file>] | status | send | off)
  airlock policy check [--json]
  airlock commit sign --base <branch> [--commit <rev>] [--key <file>]
  airlock commit verify --base <rev> --allowed-signers <file> [--commit <rev>] [--policy <sha256>] [--require-covered]
  airlock service (found | add --found)   (the MCP servers your agents already have)
  airlock service (list | add <name> | remove <name>) [--as <server>]
  airlock service rule <tool> (lookup | outside | change | none)
  airlock lease (list | limit <helper type> --can read,web,change,agents | unlimit <helper type> | verify <hash>)
  airlock pin (run <name> -- <server command> | show <name> [tool] | approve <name>)
  airlock approve (<code> [--edits <minutes>] | revoke)
  airlock passkey (list | add <name> | remove <name> | lock | unlock --account <account>)
  airlock web (list | allow <host> | remove <host>)
  airlock trust <code>
  airlock trust (site <host> [--days <n>] | list | remove <host>)
  airlock session reset <code>
  airlock session reset (--session <id> | --stateless)
`

/** Runs a shared command, or returns null when `args` is not one. */
export async function dispatch(args: readonly string[]): Promise<number | null> {
  const [command, ...rest] = args
  if (command === 'gate') return runGate(rest)
  if (command === 'approve') return runApprove(rest)
  if (command === 'audit') return runAudit(rest)
  if (command === 'passkey') return runPasskey(rest)
  if (command === 'web') return runWeb(rest)
  if (command === 'observe') return runObserve(rest)
  if (command === 'receipt') return runReceipt(rest)
  if (command === 'commit') return runCommit(rest)
  if (command === 'policy') return runPolicy(rest)
  if (command === 'lease') return runLease(rest)
  if (command === 'pin') return runPin(rest)
  if (command === 'service') return runService(rest)
  if (command === 'trust') return runTrust(rest)
  if (command === 'session') {
    const id = rest[0] === 'reset' && rest[1] === '--session' && rest.length === 3 && rest[2] ? rest[2] : undefined
    // The code of a refused call names its session, as for `approve` and `trust`.
    const code = rest[0] === 'reset' && rest.length === 2 && /^[0-9a-f]{8}$/.test(rest[1]!) ? rest[1]! : undefined
    if (id === undefined && code === undefined && !(rest[0] === 'reset' && rest[1] === '--stateless' && rest.length === 2)) return null
    try {
      const ask = code === undefined ? undefined : readAsk(code)
      if (code !== undefined && (!ask || Date.now() - ask.at > ASK_MINUTES * 60_000)) throw new Error(`there is no refused call ${code} from the last ${ASK_MINUTES} minutes`)
      const key = ask ? ask.session : rootOf(await sessionKey(id))
      const marked = readTaint(key).length > 0
      if (hasPasskeys()) await confirmed({ v: 1, kind: 'session.reset', session: key }, 'Unlock this session?', `Session: ${id ?? (code ? `the one of the refused call ${code}` : 'calls without a session')}\nAirLock forgets that it has read outside content.`)
      clearTaint(key)
      out(marked ? 'Unlocked. AirLock forgot what this session has read, but your agent still has it in its conversation. Tell it to try again.\n' : 'Nothing to clear: this session was not marked. If your agent is still refused, use the code at the end of the refusal: airlock session reset <code>\n')
      return 0
    } catch (e) {
      err(`airlock session: ${(e as Error).message}\n`)
      return 1
    }
  }
  if (command === '--help' && rest.length === 0) {
    out(USAGE)
    return 0
  }
  return null
}

export function usage(text: string): 2 {
  err(text)
  return 2
}
