// SPDX-License-Identifier: Apache-2.0
// The command contract. @victorydriveventures/airlock-mcp and the hooks inside the plugins dispatch here.
import { runCommit } from './commit'
import { runGate, sessionKey } from './gate'
import { err, out } from './io'
import { runObserve } from './observe'
import { runReceipt } from './seal'
import { clearTaint, rootOf } from './state'

export const USAGE = `Usage:
  airlock gate --hook pre-tool-use --fail-closed [--output exit-code|agent-plugins|copilot] [--agent name] [--map tools.json] [--policy policy.wasm]
  airlock observe --hook post-tool-use [--agent name]
  airlock receipt seal --ledger opfs [--output exit-code|agent-plugins]
  airlock receipt verify --ledger opfs
  airlock receipt backup (--folder <path> | --off)
  airlock commit sign --base <branch> [--commit <rev>] [--key <file>]
  airlock commit verify --base <rev> --allowed-signers <file> [--commit <rev>] [--policy <sha256>]
  airlock session reset (--session <id> | --stateless)
`

/** Runs a shared command, or returns null when `args` is not one. */
export async function dispatch(args: readonly string[]): Promise<number | null> {
  const [command, ...rest] = args
  if (command === 'gate') return runGate(rest)
  if (command === 'observe') return runObserve(rest)
  if (command === 'receipt') return runReceipt(rest)
  if (command === 'commit') return runCommit(rest)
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
