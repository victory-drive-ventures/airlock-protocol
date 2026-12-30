// SPDX-License-Identifier: Apache-2.0
// Tools that no rule names. They stay refused, but a person can look at one call and allow it once. What the tool is called decides how
// much proof that takes. The server chose the name, so a name can only ask for more proof: a harmless one earns nothing.
import { GROUP_RULES } from '../../../src/lib/services'
import { ALL } from './found'
import { BY_ID } from './toolmap'

export type Risk = 'high' | 'unknown'
const HIGH = new Set(
  ('delete remove destroy drop purge erase wipe truncate reset revoke rotate pay payment payments payout refund transfer purchase buy charge withdraw trade ' +
    'grant permission permissions invite admin token tokens secret secrets credential credentials password ' +
    'deploy publish release merge exec execute eval run script shell command sql terminal impersonate').split(' '),
)
const wordsOf = (name: string): string[] => name.replace(/([a-z\d])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z\d]+/)
const lastPart = (tool: string): string => /^mcp__.+?__(.+)$/.exec(tool)?.[1] ?? tool
export const riskOf = (tool: string): Risk => (wordsOf(lastPart(tool)).some((w) => HIGH.has(w)) ? 'high' : 'unknown')

/** AirLock looked at this tool and always refuses it. No single approval opens it, whatever the person calls the server. */
export const alwaysRefused = (tool: string): boolean => ALL.some((s) => s.tools.blocked.includes(lastPart(tool)))

/** The service that has rules for this tool, which nobody added yet. */
export function serviceFor(tool: string): string | undefined {
  const name = lastPart(tool)
  const id = BY_ID.test(tool)
  return ALL.find((s) => ((id && [...s.tools.outside, ...s.tools.lookup].includes(name)) || tool === `mcp__${s.id}__${name}` || tool === `mcp__claude_ai_${s.name.replace(/\W/g, '_')}__${name}`) && (Object.keys(GROUP_RULES) as (keyof typeof GROUP_RULES)[]).some((g) => s.tools[g].includes(name)))?.id
}
