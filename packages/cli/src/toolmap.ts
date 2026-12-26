// SPDX-License-Identifier: Apache-2.0
// Which policy action each agent tool stands for. This is a classification, not a policy: the
// allow/deny logic is only in policies/airlock.rego. A tool that is in neither the operator's map,
// the client's portable tool profile nor these defaults becomes `mcp.unmapped.*`, which is denied.
import { existsSync, readFileSync } from 'node:fs'
import { validateToolMap, type ProxyToolMap } from '../../../src/lib/mcpImport'
import type { PolicyInput } from '../../../spec/airlock-pep'
import type { ReceiptContext } from '../../../src/lib/ledger'
import { sha256 } from './context'
import { GateError } from './io'
import { serviceFile } from './state'

export type Entry = ProxyToolMap[string]

export const READ: Entry = { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] }
export const WEB: Entry = { action: 'mcp.browser.extract_dom', taint_lineage: [] }
export const EXEC: Entry = { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'] }
export const AGENT: Entry = { action: 'aisafety.subagent.privilege_decay', taint_lineage: ['INTERNAL_VERIFIED'] }

const table = (rows: readonly (readonly [Entry, string])[]): Map<string, Entry> => new Map(rows.flatMap(([e, names]) => names.split(' ').map((n) => [n, e] as const)))

const OWN_TOOLS = ['mcp__airlock__', 'mcp__plugin_airlock_airlock__', 'mcp__airlock_airlock__', 'mcp_airlock_', 'airlock__', 'airlock-'].flatMap((p) => [`${p}airlock_check`, `${p}airlock_ledger_verify`]).join(' ')

/** Documented tool names: Claude Code, Codex, Copilot CLI, Devin CLI, Antigravity, Grok Build. */
const DEFAULTS = table([
  [READ, 'Read Grep Glob LS NotebookRead TodoWrite AskUserQuestion Skill ToolSearch EnterPlanMode ExitPlanMode TaskCreate TaskGet TaskList TaskUpdate TaskOutput TaskStop'],
  [READ, 'read grep glob rg view notebook_read get_output todo_write update_todo update_plan ask_user ask_user_question exit_plan_mode skill read_subagent mcp_list_servers mcp_list_tools read_file list_resources'],
  [READ, 'view_image list_mcp_resources list_mcp_resource_templates message_user ask_question read_powershell list_powershell read_bash list_bash'],
  [READ, 'view_file list_dir find_by_name grep_search command_status wait wait_5_seconds finish ask_permission ask_custom_permission list_permissions GetDynamicTools collaborationwait_agent collaborationlist_agents'],
  // Claude Code in the cloud: shows a recap at the end of a turn.
  [READ, 'WrapUp'],
  // Grok Build: finds MCP tools by name. Calling one goes through `use_tool`, which is not listed here, so it stays refused.
  [READ, 'search_tool'],
  // AirLock's own two read-only tools, under each client's naming scheme.
  [READ, OWN_TOOLS],
  [WEB, 'WebFetch WebSearch webfetch web_fetch web_search search_web webrun read_url_content read_resource mcp_read_resource read_mcp_resource'],
  [EXEC, 'Bash PowerShell Edit Write MultiEdit NotebookEdit KillShell'],
  [EXEC, 'exec bash powershell shell run_command run_program write_to_process kill_shell edit write create apply_patch str_replace_editor notebook_edit write_file edit_file manage_task schedule stop_powershell write_powershell stop_bash write_bash'],
  [EXEC, 'write_to_file replace_file_content multi_replace_file_content sed_file send_command_input run_terminal_command search_replace hashline_edit Delete'],
  [AGENT, 'Agent Task task run_subagent invoke_subagent spawn_agent spawn_subagent collaborationspawn_agent'],
])

/** Agent Plugins 1.1 portable tool profiles. `mcp` is absent on purpose: an MCP tool needs an operator entry. */
const PROFILES = table([
  [READ, 'file.read'],
  [EXEC, 'file.modify shell'],
  [WEB, 'web.fetch web.search'],
])

/** The classification as text. Its hash is in every receipt's context, and `airlock receipt replay` reads a saved copy of it. */
export const BUILTIN = JSON.stringify([[...DEFAULTS], [...PROFILES], OWN_TOOLS])

export interface ToolMap {
  readonly entries: ReadonlyMap<string, Entry>
  readonly hashes: ReceiptContext['tool_map']
  /** The operator's file as it was read. */
  readonly bytes?: Uint8Array
}

/** Every action a listed tool can lead to. */
export const knownActions = (map: ToolMap): string[] => [...DEFAULTS.values(), ...PROFILES.values(), ...map.entries.values()].map((e) => e.action)

function checkMap(raw: unknown): Map<string, Entry> {
  const problems = validateToolMap(raw)
  if (problems.length) throw new GateError('config', `invalid tool map: ${problems.join('; ')}`)
  return new Map(Object.entries(raw as ProxyToolMap))
}
export const parseMap = (text: string): Map<string, Entry> => checkMap(JSON.parse(text))
export function parseBuiltin(text: string): { defaults: Map<string, Entry>; profiles: Map<string, Entry> } {
  const [defaults, profiles] = JSON.parse(text) as [[string, Entry][], [string, Entry][]]
  return { defaults: new Map(defaults), profiles: new Map(profiles) }
}

/** The operator's file, or else the rules that `airlock service add` wrote. */
export function loadToolMap(named: string | undefined): ToolMap {
  const path = named ?? (existsSync(serviceFile()) ? serviceFile() : undefined)
  const builtin_sha256 = sha256(BUILTIN)
  if (!path) return { entries: new Map(), hashes: { builtin_sha256, operator_sha256: null } }
  let raw: unknown
  let bytes: Buffer
  try {
    bytes = readFileSync(path)
    raw = JSON.parse(bytes.toString('utf8'))
  } catch (e) {
    throw new GateError('config', `cannot read tool map: ${(e as Error).message}`)
  }
  return { entries: checkMap(raw), hashes: { builtin_sha256, operator_sha256: sha256(bytes) }, bytes }
}

export function toPolicyInput(tool: string, args: unknown, profile: string | undefined, operator: ReadonlyMap<string, Entry>): PolicyInput {
  const e = operator.get(tool) ?? (profile === undefined ? DEFAULTS.get(tool) : PROFILES.get(profile) ?? (OWN_TOOLS.split(' ').includes(tool) ? DEFAULTS.get(tool) : undefined))
  if (!e) return { action: `mcp.unmapped.${tool}`, taint_lineage: [] }
  const input: PolicyInput = { action: e.action, taint_lineage: [...e.taint_lineage] }
  if (e.limit !== undefined) input.limit = e.limit
  if (e.amount !== undefined) input.amount = e.amount
  else if (e.amount_arg !== undefined) {
    const v = args !== null && typeof args === 'object' && Object.hasOwn(args, e.amount_arg) ? (args as Record<string, unknown>)[e.amount_arg] : undefined
    const n = typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN
    // A missing or odd amount can only step up or deny.
    input.amount = Number.isFinite(n) && n >= 0 ? n : Number.MAX_SAFE_INTEGER
  }
  return input
}
