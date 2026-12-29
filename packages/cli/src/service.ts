// SPDX-License-Identifier: Apache-2.0
// `airlock service`: rules for services with an MCP server. The agent connects to the service itself; AirLock's hook then
// judges each call by name. Nothing is sent to the service from here.
import { existsSync, readFileSync } from 'node:fs'
import { GROUP_RULES, listSource, toolPrefixes, type Service } from '../../../src/lib/services'
import { LOCAL_SERVERS } from '../../../src/lib/localServers'
import { ALL, findServers, type Found } from './found'
import { envPath } from './gate'
import { confirmed, hasPasskeys } from './passkey'
import { terminal, typed } from './approve'
import { err, oneLine, out } from './io'
import { serviceFile, writeServices } from './state'
import { parseMap, type Entry } from './toolmap'

/** `--as` names a server that the agent calls something else, such as a connector that has only an id. */
const prefixes = (s: Service, as?: string): string[] => (as === undefined ? toolPrefixes(s) : [`mcp__${as}__`])
const ours = (s: Service, tool: string, as?: string): boolean => prefixes(s, as).some((p) => tool.startsWith(p))
const KINDS = { lookup: 'looks up names or ids, or works only on this computer: always allowed, and treated as trusted', outside: 'reads what other people can write: allowed, and then commands and changes are refused in that session', change: 'changes something: allowed until the session has read outside content' }
const rules = (s: Service, as?: string): [string, Entry][] => (Object.keys(GROUP_RULES) as (keyof typeof GROUP_RULES)[]).flatMap((g) => s.tools[g].flatMap((t) => prefixes(s, as).map((p): [string, Entry] => [p + t, GROUP_RULES[g]])))

/** The rules that were there, with those of this service brought up to date. A rule that a person gave a tool AirLock does not know stays. */
function withRules(now: ReadonlyMap<string, Entry>, s: Service, as?: string): Map<string, Entry> {
  const known = new Set(prefixes(s, as).flatMap((p) => Object.values(s.tools).flat().map((t) => p + t)))
  return new Map([...[...now].filter(([t]) => !known.has(t)), ...rules(s, as)])
}
const asOf = (f: Found): string | undefined => (toolPrefixes(f.service!).includes(`mcp__${f.name}__`) ? undefined : f.name)

/** `service found` shows the servers your agents have. `service add --found` adds the rules for all that AirLock knows. */
function runFound(add: boolean): number {
  try {
    const { found, unread } = findServers()
    const now = existsSync(serviceFile()) ? parseMap(readFileSync(serviceFile(), 'utf8')) : new Map<string, Entry>()
    const known = found.filter((f) => f.service)
    const missing = (f: Found): boolean => rules(f.service!, asOf(f)).some(([t, e]) => JSON.stringify(now.get(t)) !== JSON.stringify(e))
    const todo = known.filter(missing)
    if (!found.length) out('No MCP servers were found in the settings of your agents.\n')
    for (const f of known) out(`  ${f.name.padEnd(28)} ${f.service!.name}: ${!todo.includes(f) ? 'rules are up to date' : add ? 'rules added' : 'rules missing or out of date'}\n`)
    for (const f of found.filter((x) => !x.service)) out(`  ${oneLine(f.name).padEnd(28)} ${f.posesAs ? `NOT ${f.posesAs.name}, or not in every project: it has that name, but goes somewhere else. Rename it, because rules go by name` : 'AirLock has no rules for it. A person can allow single calls, or say what a tool does with: service rule'}\n`)
    for (const f of unread) err(`airlock service: could not read ${f}\n`)
    if (add && todo.length) writeServices(Object.fromEntries(todo.reduce((m, f) => withRules(m, f.service!, asOf(f)), now)))
    if (add) out(`\n${todo.length ? `Added rules for ${todo.length} of ${known.length} known servers. They` : 'Nothing to add. The rules'} hold in every project and session, until you remove them.\n`)
    else if (todo.length) out('\nTo add them all: npx @victorydriveventures/airlock-mcp service add --found\n')
    if (envPath('AIRLOCK_TOOL_MAP')) err('airlock service: AIRLOCK_TOOL_MAP is set, so AirLock uses that file and not these rules\n')
    return unread.length ? 1 : 0
  } catch (e) {
    err(`airlock service: ${oneLine((e as Error).message)}\n`)
    return 1
  }
}

export async function runService(args: readonly string[]): Promise<number> {
  if (args[0] === 'rule') return runRule(args.slice(1))
  if (args.join(' ') === 'found' || args.join(' ') === 'add --found') return runFound(args[0] === 'add')
  const at = args.indexOf('--as')
  const as = at === -1 ? undefined : args[at + 1]
  const [verb, name] = args
  const service = ALL.find((s) => s.id === name)
  if (!((verb === 'list' && args.length === 1) || ((verb === 'add' || verb === 'remove') && (args.length === 2 || (at === 2 && args.length === 4 && /^[\w-]{1,64}$/.test(as!)))))) {
    err('airlock service: expected: npx @victorydriveventures/airlock-mcp service (list | found | add --found | add <name> [--as <server>] | remove <name> [--as <server>] | rule <tool> (lookup | outside | change | none))\n')
    return 2
  }
  try {
    const now = existsSync(serviceFile()) ? parseMap(readFileSync(serviceFile(), 'utf8')) : new Map<string, Entry>()
    const has = (s: Service): boolean => [...now.keys()].some((t) => ours(s, t))
    if (verb === 'list') {
      for (const s of ALL) out(`${s.id.padEnd(16)} ${has(s) ? 'rules added' : 'not added  '}  ${s.tested ? 'tested    ' : 'not tested'}  ${s.at}\n`)
      out('Not tested: nobody has used the service itself through AirLock yet. Its rules were only tested against a stand-in server.\n')
      return 0
    }
    if (!service) throw new Error(`there are no rules for "${oneLine(name!)}". Available: ${ALL.map((s) => s.id).join(', ')}`)
    writeServices(Object.fromEntries(verb === 'add' ? withRules(now, service, as) : [...now].filter(([t]) => !ours(service, t, as))))
    if (verb === 'remove') out(`Removed the rules for ${service.name}. AirLock now refuses all of its tools.\n`)
    else {
      const n = (g: keyof Service['tools']): number => service.tools[g].length
      out(
        `Added rules for ${service.name}, from ${listSource(service)} on ${service.checked}:\n` +
          `  ${n('lookup')} look up names and ids: allowed\n  ${n('outside')} read content other people can write: allowed, and then commands and changes are refused in that session\n  ${n('change')} change something: allowed until then\n  ${n('blocked')} always refused${n('blocked') ? `: ${service.tools.blocked.join(', ')}` : ''}\n  Any other tool of this service: refused\n` +
          `The rules go by the server's name in your agent, so it must be called "${as ?? service.id}"${as === undefined ? ', or be connected on claude.ai,' : ''} and use: ${service.at}\n` +
          (service.tested ? '' : `Not tested on a real ${service.name} ${LOCAL_SERVERS.includes(service) ? 'server' : 'account'} yet, so watch what the first few calls do\n`),
      )
    }
    if (envPath('AIRLOCK_TOOL_MAP')) err('airlock service: AIRLOCK_TOOL_MAP is set, so AirLock uses that file and not these rules\n')
    return 0
  } catch (e) {
    err(`airlock service: ${(e as Error).message}\n`)
    return 1
  }
}

/** One rule for one tool of a server AirLock does not know. Only a person can say what such a tool does. */
async function runRule(args: readonly string[]): Promise<number> {
  const [tool = '', kind = ''] = args
  const known = Object.hasOwn(KINDS, kind)
  if (args.length !== 2 || !/^mcp__[\w-]{1,120}$/.test(tool) || !(known || kind === 'none')) {
    err('airlock service: expected: npx @victorydriveventures/airlock-mcp service rule <tool> (lookup | outside | change | none), with the whole name, such as mcp__myserver__mytool\n')
    return 2
  }
  try {
    const now = existsSync(serviceFile()) ? parseMap(readFileSync(serviceFile(), 'utf8')) : new Map<string, Entry>()
    if (known) {
      if (!terminal()) throw new Error('a person has to run this in a terminal')
      const meaning = `${tool}\nThis tool ${KINDS[kind as keyof typeof KINDS]}.`
      out(`${meaning}\nAirLock cannot check that. If it can do more than one of these, leave it refused.\n`)
      if (hasPasskeys()) await confirmed({ v: 1, kind: 'service.rule', tool, rule: kind }, 'Allow a tool?', meaning)
      else if (!(await typed(`To allow it, type ${kind}: `, kind))) {
        out('Not allowed. Nothing changed.\n')
        return 1
      }
      now.set(tool, GROUP_RULES[kind as keyof typeof KINDS])
    } else now.delete(tool)
    writeServices(Object.fromEntries(now))
    out(known ? `Added a rule for ${tool}\n` : `Removed the rule for ${tool}\n`)
    if (envPath('AIRLOCK_TOOL_MAP')) err('airlock service: AIRLOCK_TOOL_MAP is set, so AirLock uses that file and not these rules\n')
    return 0
  } catch (e) {
    err(`airlock service: ${oneLine((e as Error).message)}\n`)
    return 1
  }
}
