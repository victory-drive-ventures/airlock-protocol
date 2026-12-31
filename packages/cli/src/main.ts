// SPDX-License-Identifier: Apache-2.0
// The command contract. @victorydriveventures/airlock-mcp and the hooks inside the plugins dispatch here.
import { randomBytes } from 'node:crypto'
import { basename } from 'node:path'
import { askOf, runApprove, runWeb } from './approve'
import { runAudit } from './audit'
import { runCommit } from './commit'
import { runGate, sessionKey } from './gate'
import { err, oneLine, out } from './io'
import { runLease } from './lease'
import { runObserve } from './observe'
import { confirmed, runPasskey } from './passkey'
import { terminal } from './person'
import { runPhone } from './phone'
import { runPin, visible } from './pin'
import { runPolicy } from './policycheck'
import { runQuestion } from './question'
import { runReceipt } from './seal'
import { runService } from './service'
import { buildReceipt } from '../../../src/wire/index'
import { clearTaint, closeAsk, readAsks, readSources, readTaint, stoppedBy, rootOf, writePending } from './state'
import { runSaved } from './saved'
import { runTrust, shown, UNKNOWN } from './trust'
import { runWalls } from './wallssetup'

export const USAGE = `Usage:
  airlock gate --hook pre-tool-use --fail-closed [--output exit-code|agent-plugins|copilot] [--agent name] [--map tools.json] [--policy policy.wasm]
  airlock observe --hook post-tool-use [--agent name]
  airlock observe --hook user-prompt-submit --agent claude-code
  airlock question --hook permission-request --agent claude-code
  airlock receipt seal --ledger opfs [--output exit-code|agent-plugins]
  airlock receipt verify --ledger opfs [--require-pq]
  airlock receipt backup (--folder <path> | --off)
  airlock receipt anchor [--check]
  airlock receipt replay <number | hash>
  airlock audit (connect <https address> --key <public key file> --token-file <file> [--device-key <SSH key file>] | status | send | off)
  airlock policy check [--json]
  airlock commit sign --base <branch> [--commit <rev>] [--key <file>] [--in-toto]
  airlock commit verify --base <rev> (--allowed-signers <file> | --public-key <PEM file>) [--commit <rev>] [--policy <sha256>] [--require-covered]
  airlock service (found | add --found)   (the MCP servers your agents already have)
  airlock service (list | add <name> | remove <name>) [--as <server>]
  airlock service rule <tool> (lookup | outside | change | none)
  airlock lease (list | limit <helper type> --can read,web,change,agents | unlimit <helper type> | verify <hash>)
  airlock pin (run <name> -- <server command> | show <name> [tool] | approve <name>)
  airlock approve (<code> [--edits <minutes>] | revoke)
  airlock passkey (list | add <name> | remove <name> | lock | unlock --account <account>)
  airlock phone [setup [name] | check | add <name> --address <https address> | serve | list]   (allow single calls from your phone)
  airlock web (list | allow <host> | remove <host>)
  airlock trust [--days <n>]
  airlock trust <code>
  airlock trust (site <host> | docs [on | off] | service context7 | github <owner>) [--days <n>] | trust list | trust (remove | never) (<host> | docs | context7 | github:<owner>)
  airlock saved [list | restore <id> | databases [on | off]]   (work saved before a risky command you approved, and copies of databases)
  airlock walls [on [--allow <host>,<host>] [--no-packages] | off | check]   (Claude Code's sandbox around every command)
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
  if (command === 'phone') return runPhone(rest)
  if (command === 'web') return runWeb(rest)
  if (command === 'observe') return runObserve(rest)
  if (command === 'question') return runQuestion(rest)
  if (command === 'receipt') return runReceipt(rest)
  if (command === 'commit') return runCommit(rest)
  if (command === 'policy') return runPolicy(rest)
  if (command === 'lease') return runLease(rest)
  if (command === 'pin') return runPin(rest)
  if (command === 'service') return runService(rest)
  if (command === 'trust') return runTrust(rest)
  if (command === 'saved') return runSaved(rest)
  if (command === 'walls') return runWalls(rest)
  if (command === 'session') {
    const id = rest[0] === 'reset' && rest[1] === '--session' && rest.length === 3 && rest[2] ? rest[2] : undefined
    // The code of a refused call names its session, as for `approve` and `trust`.
    const code = rest[0] === 'reset' && rest.length === 2 && /^[0-9a-f]{8}$/.test(rest[1]!) ? rest[1]! : undefined
    if (id === undefined && code === undefined && !(rest[0] === 'reset' && rest[1] === '--stateless' && rest.length === 2)) return null
    try {
      if (!terminal()) throw new Error('a person has to run this in a terminal')
      // Also after it was approved: the person may first allow one call and then unlock the session.
      const ask = code === undefined ? undefined : askOf(code)
      const key = ask ? ask.session : rootOf(await sessionKey(id))
      const tags = readTaint(key)
      const stopped = stoppedBy(key) !== undefined
      const marked = tags.length > 0 || stopped
      if (!marked) {
        out('Nothing to clear: this session is not locked. If your agent is still refused, use the code at the end of the refusal: npx @victorydriveventures/airlock-mcp session reset <code>\n')
        return 0
      }
      const sources = readSources(key)
      const named = sources.filter((s) => s !== UNKNOWN).map(shown).sort()
      // Someone who has read a hundred sites does not read a hundred names.
      const list = [...named.slice(0, 8), ...(named.length > 8 ? [`${named.length - 8} more`] : []), ...(sources.includes(UNKNOWN) ? ['something whose source AirLock cannot name'] : [])].join(', ')
      await confirmed({ v: 1, kind: 'session.reset', session: key }, 'Unlock this session?', { facts: [['Session', id ?? (ask ? `Refused call${ask.cwd === undefined ? '' : ` in ${visible(oneLine(basename(ask.cwd)))}`}` : 'Calls without a session')], ...(list ? [['It read', list] as const] : [])], means: `${stopped ? 'You stopped it from your phone. It can then go on.\n' : ''}AirLock forgets that it has read outside content.` })
      // Before the lock goes: an unlock that cannot be recorded does not happen.
      writePending(buildReceipt({ action: 'airlock.session.reset', taint_lineage: tags }, { allow: true, status: 'ALLOW', reason: `A person unlocked this session${stopped ? ', which they had stopped from their phone' : ''}${list && `${stopped ? ' and' : ','} which had read ${list}`}. Its earlier outside content no longer counts.`, reason_code: 'airlock.session.reset', blast_radius: 'HIGH', output_taint_lineage: [] }, 0, `cli-session:reset#${key.slice(0, 12)}-${randomBytes(4).toString('hex')}`))
      clearTaint(key)
      // What only the lock held back can run now, so nobody has to answer it. A command that can destroy work still waits.
      for (const a of readAsks()) if (a.session === key && !a.used && (a.why ?? ['outside']).join() === 'outside') closeAsk(a, 'unlocked')
      if (readTaint(key).length) throw new Error('the session is still locked, because something marked it again meanwhile. Wait until your agent has stopped, then run this again')
      out(`Unlocked${list && `. It had read: ${list}`}.\nIt locks again when it reads something new from outside, and the refusal then says when and why.\nAirLock forgot what this session has read, but your agent still has it in its conversation. Tell it to try again.\n`)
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
