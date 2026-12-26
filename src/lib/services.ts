// SPDX-License-Identifier: Apache-2.0
// Real services with an MCP server of their own. services.json holds each server's exact tool list on the `checked` date. A
// tool the service adds later is in no group, so AirLock refuses it.
import type { Decision, PolicyInput } from './airlock'
import data from './services.json'

/**
 * `lookup`: names and ids; allowed, and treated as trusted. `outside`: content other people can write; allowed, and it locks the
 * session. `change`: allowed until the session is locked. `blocked`: always refused.
 */
export type ToolGroup = 'lookup' | 'outside' | 'change' | 'blocked'
export interface Service {
  id: string
  name: string
  category: string
  blurb: string
  /** The file name of its logo, in src/assets/logos. */
  logo: string
  /** Something to ask for. It only needs tools that look things up or read. */
  ask: string
  /** The address of a remote server, or the command that starts a local one. */
  at: string
  docs: string
  checked: string
  /** Whether a real model used the service itself through AirLock. If not, only the rules were tested, against a stand-in server. */
  tested: boolean
  /** Where the tool list came from: the server, the vendor's documentation, or the code of the server the vendor publishes. */
  list: string
  /** For Claude Code: the command, and what to do next. */
  connect: string
  then: string
  /** What a person should know before choosing it. */
  note?: string
  tools: Record<ToolGroup, string[]>
}
export const SERVICES: readonly Service[] = data.services
/** What the rules are based on, for the page and the command. */
export const listSource = (s: Service): string => (s.list === 'docs' ? `the tool list in ${s.name}'s documentation` : s.list === 'code' ? `the tools in the server ${s.name} publishes` : `the tool list ${s.name} gave`)
/** The policy action each group stands for. `blocked` has none, so the policy refuses it. */
export const GROUP_RULES = {
  lookup: { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] },
  outside: { action: 'mcp.browser.extract_dom', taint_lineage: [] },
  change: { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'] },
}
/** Decides a few of a service's tools in order, as one session: what a call brings in counts for the calls after it. */
export function decideInOrder(s: Service, tools: readonly string[], evaluate: (input: PolicyInput) => Decision | null): { tool: string; group: ToolGroup; decision: Decision | null }[] {
  const session = new Set<string>()
  return tools.map((tool) => {
    const group = (Object.keys(s.tools) as ToolGroup[]).find((g) => s.tools[g].includes(tool)) ?? 'blocked'
    const rule = group === 'blocked' ? { action: `mcp.unmapped.mcp__${s.id}__${tool}`, taint_lineage: [] } : GROUP_RULES[group]
    const decision = evaluate({ action: rule.action, taint_lineage: [...new Set([...rule.taint_lineage, ...session])].sort() })
    if (decision?.allow) for (const t of decision.output_taint_lineage) session.add(t)
    return { tool, group, decision }
  })
}
export const isRemote = (s: Service): boolean => s.at.startsWith('https:')
