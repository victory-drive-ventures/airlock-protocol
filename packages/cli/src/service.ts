// SPDX-License-Identifier: Apache-2.0
// `airlock service`: rules for services with an MCP server. The agent connects to the service itself; AirLock's hook then
// judges each call by name. Nothing is sent to the service from here.
import { existsSync, readFileSync } from 'node:fs'
import { GROUP_RULES, listSource, SERVICES, type Service } from '../../../src/lib/services'
import { envPath } from './gate'
import { err, oneLine, out } from './io'
import { serviceFile, writeServices } from './state'
import { parseMap, type Entry } from './toolmap'

/** `mcp__<server>__<tool>` is how Claude Code and Codex name a server's tools, and how AirLock names Antigravity's. */
const prefix = (s: Service): string => `mcp__${s.id}__`
const rules = (s: Service): [string, Entry][] => (Object.keys(GROUP_RULES) as (keyof typeof GROUP_RULES)[]).flatMap((g) => s.tools[g].map((t): [string, Entry] => [prefix(s) + t, GROUP_RULES[g]]))

export async function runService(args: readonly string[]): Promise<number> {
  const [verb, name] = args
  const service = SERVICES.find((s) => s.id === name)
  if (!((verb === 'list' && args.length === 1) || ((verb === 'add' || verb === 'remove') && args.length === 2))) {
    err('airlock service: expected: airlock service (list | add <name> | remove <name>)\n')
    return 2
  }
  try {
    const now = existsSync(serviceFile()) ? parseMap(readFileSync(serviceFile(), 'utf8')) : new Map<string, Entry>()
    const has = (s: Service): boolean => [...now.keys()].some((t) => t.startsWith(prefix(s)))
    if (verb === 'list') {
      for (const s of SERVICES) out(`${s.id.padEnd(16)} ${has(s) ? 'rules added' : 'not added  '}  ${s.tested ? 'tested    ' : 'not tested'}  ${s.at}\n`)
      out('Not tested: nobody has used the service itself through AirLock yet. Its rules were only tested against a stand-in server.\n')
      return 0
    }
    if (!service) throw new Error(`there are no rules for "${oneLine(name!)}". Available: ${SERVICES.map((s) => s.id).join(', ')}`)
    const next = [...now].filter(([t]) => !t.startsWith(prefix(service)))
    if (verb === 'add') next.push(...rules(service))
    writeServices(Object.fromEntries(next))
    if (verb === 'remove') out(`Removed the rules for ${service.name}. AirLock now refuses all of its tools.\n`)
    else {
      const n = (g: keyof Service['tools']): number => service.tools[g].length
      out(
        `Added rules for ${service.name}, from ${listSource(service)} on ${service.checked}:\n` +
          `  ${n('lookup')} look up names and ids: allowed\n  ${n('outside')} read content other people can write: allowed, and then commands and changes are refused in that session\n  ${n('change')} change something: allowed until then\n  ${n('blocked')} always refused${n('blocked') ? `: ${service.tools.blocked.join(', ')}` : ''}\n  Any other tool of this service: refused\n` +
          `The rules go by the server's name in your agent, so it must be called "${service.id}" and use: ${service.at}\n` +
          (service.tested ? '' : `Not tested on a real ${service.name} account yet, so watch what the first few calls do\n`),
      )
    }
    if (envPath('AIRLOCK_TOOL_MAP')) err('airlock service: AIRLOCK_TOOL_MAP is set, so AirLock uses that file and not these rules\n')
    return 0
  } catch (e) {
    err(`airlock service: ${(e as Error).message}\n`)
    return 1
  }
}
