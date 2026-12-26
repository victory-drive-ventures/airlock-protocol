// SPDX-License-Identifier: Apache-2.0
// The command contract. @victorydriveventures/airlock-mcp and the hooks inside the plugins dispatch here.
import { runApprove, runWeb } from './approve'
import { runAudit } from './audit'
import { runCommit } from './commit'
import { runGate, sessionKey } from './gate'
import { err, out } from './io'
import { runLease } from './lease'
import { runObserve } from './observe'
import { runPin } from './pin'
import { runPolicy } from './policycheck'
import { runReceipt } from './seal'
import { runService } from './service'
import { clearTaint, rootOf } from './state'

export const USAGE = `Usage:
  airlock gate --hook pre-tool-use --fail-closed [--output exit-code|agent-plugins|copilot] [--agent name] [--map tools.json] [--policy policy.wasm]
  airlock observe --hook post-tool-use [--agent name]
  airlock receipt seal --ledger opfs [--output exit-code|agent-plugins]
  airlock receipt verify --ledger opfs [--require-pq]
  airlock receipt backup (--folder <path> | --off)
  airlock receipt anchor [--check]
  airlock receipt replay <number | hash>
  airlock audit (connect <https address> --key <public key file> --token-file <file> [--device-key <SSH key file>] | status | send | off)
  airlock policy check [--json]
  airlock commit sign --base <branch> [--commit <rev>] [--key <file>]
  airlock commit verify --base <rev> --allowed-signers <file> [--commit <rev>] [--policy <sha256>] [--require-covered]
  airlock service (list | add <name> | remove <name>)
  airlock lease (list | limit <helper type> --can read,web,change,agents | unlimit <helper type> | verify <hash>)
  airlock pin (run <name> -- <server command> | show <name> [tool] | approve <name>)
  airlock approve (<code> [--edits <minutes>] | revoke)
  airlock web (list | allow <host> | remove <host>)
  airlock session reset (--session <id> | --stateless)
`

/** Runs a shared command, or returns null when `args` is not one. */
export async function dispatch(args: readonly string[]): Promise<number | null> {
  const [command, ...rest] = args
  if (command === 'gate') return runGate(rest)
  if (command === 'approve') return runApprove(rest)
  if (command === 'audit') return runAudit(rest)
  if (command === 'web') return runWeb(rest)
  if (command === 'observe') return runObserve(rest)
  if (command === 'receipt') return runReceipt(rest)
  if (command === 'commit') return runCommit(rest)
  if (command === 'policy') return runPolicy(rest)
  if (command === 'lease') return runLease(rest)
  if (command === 'pin') return runPin(rest)
  if (command === 'service') return runService(rest)
  if (command === 'session') {
    const id = rest[0] === 'reset' && rest[1] === '--session' && rest.length === 3 && rest[2] ? rest[2] : undefined
    if (id === undefined && !(rest[0] === 'reset' && rest[1] === '--stateless' && rest.length === 2)) return null
    clearTaint(rootOf(await sessionKey(id)))
    return 0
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
