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

// Claude in Chrome, the browser extension that comes with Claude. Running a script in a page is in no list, so it is refused.
const CHROME = 'mcp__claude-in-chrome__'
const CHROME_LOOKUP = 'tabs_create_mcp tabs_close_mcp resize_window list_connected_browsers select_browser switch_browser'
const CHROME_READS = 'navigate find get_page_text read_page read_console_messages read_network_requests tabs_context_mcp'
const CHROME_ACTS = 'form_input file_upload upload_image gif_creator'
const chrome = (names: string): string => names.split(' ').map((n) => CHROME + n).join(' ')
// The browser inside the Claude desktop app. It has the same tools under another name, and a few of its own.
const PANE = 'mcp__Claude_Browser__'
const pane = (names: string): string => names.split(' ').map((n) => PANE + n).join(' ')
/** What `computer` does with these only shows the page. Everything else clicks, types or drags. */
const LOOKS = ['screenshot', 'zoom', 'wait', 'scroll', 'scroll_to']
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

/** The rule for each step of a Claude in Chrome call, or undefined for a step that has none. Two of its tools can both read and act. */
function chromeSteps(tool: string, args: unknown): (Entry | undefined)[] {
  if (tool === `${CHROME}computer` || tool === `${PANE}computer`) return [isObject(args) && LOOKS.includes(args.action as string) ? WEB : EXEC]
  if (tool !== `${CHROME}browser_batch`) return [DEFAULTS.get(tool)]
  if (!isObject(args) || !Array.isArray(args.actions)) return [undefined]
  return args.actions.flatMap((a) => (isObject(a) && typeof a.name === 'string' && a.name !== 'browser_batch' ? chromeSteps(CHROME + a.name, a.input) : [undefined]))
}
/** Whether a batch that also clicks or types brings back what a page says. */
export const chromeReads = (tool: string, args: unknown): boolean => tool === `${CHROME}browser_batch` && chromeSteps(tool, args).includes(WEB)
/** Every address the call goes to. `back` and `forward` are not addresses, so they count as unknown. */
export function chromeUrls(tool: string, args: unknown): string[] {
  if (!isObject(args)) return []
  if (tool === `${CHROME}browser_batch`) return Array.isArray(args.actions) ? args.actions.flatMap((a) => (isObject(a) && a.name !== 'browser_batch' ? chromeUrls(`${CHROME}${String(a.name)}`, a.input) : [])) : []
  return tool === `${CHROME}navigate` ? [args.url === 'back' || args.url === 'forward' || typeof args.url !== 'string' ? 'unknown:' : args.url] : []
}
/** The strictest step decides. The agent wrote the whole batch before it saw a page, so a page cannot have chosen a click in it. */
function chromeRule(tool: string, args: unknown): Entry | undefined {
  const steps = chromeSteps(tool, args)
  return steps.length === 0 || steps.includes(undefined) ? undefined : [EXEC, WEB, READ].find((e) => steps.includes(e))
}

/** Claude Code: how a helper agent hands its report to the agent that started it. Both share one session, so what the helper has read locks both. */
export const REPORT = 'SubagentHandback'

/** Documented tool names: Claude Code, Codex, Copilot CLI, Devin CLI, Antigravity, Grok Build. */
const DEFAULTS = table([
  [READ, 'Read Grep Glob LS NotebookRead TodoWrite AskUserQuestion Skill ToolSearch EnterPlanMode ExitPlanMode TaskCreate TaskGet TaskList TaskUpdate TaskOutput TaskStop'],
  [READ, 'read grep glob rg view notebook_read get_output todo_write update_todo update_plan ask_user ask_user_question exit_plan_mode skill read_subagent mcp_list_servers mcp_list_tools read_file list_resources'],
  [READ, 'view_image list_mcp_resources list_mcp_resource_templates message_user ask_question read_powershell list_powershell read_bash list_bash'],
  [READ, 'view_file list_dir find_by_name grep_search command_status wait wait_5_seconds finish ask_permission ask_custom_permission list_permissions GetDynamicTools collaborationwait_agent collaborationlist_agents'],
  // Claude Code in the cloud: shows a recap at the end of a turn.
  [READ, 'WrapUp'],
  [READ, REPORT],
  // Grok Build: finds MCP tools by name. Calling one goes through `use_tool`, which is not listed here, so it stays refused.
  [READ, 'search_tool'],
  // The Claude desktop app: the plan shown next to the conversation, and the recap at the end of a turn.
  [READ, 'mcp__ccd_turn__update_plan mcp__ccd_turn__wrap_up'],
  [READ, chrome(CHROME_LOOKUP)],
  [WEB, chrome(CHROME_READS)],
  [EXEC, chrome(`${CHROME_ACTS} computer browser_batch`)],
  [READ, pane('resize_window preview_list tabs_select')],
  [WEB, pane('navigate find get_page_text read_page read_console_messages')],
  [EXEC, pane('computer preview_start')],
  // The Claude desktop app: which panel is open, and which sessions there are. A terminal can show anything, also a page.
  [READ, 'mcp__ccd_view__show_pane mcp__ccd_session_mgmt__list_sessions'],
  [EXEC, 'mcp__ccd_directory__change_directory'],
  [WEB, 'mcp__terminal__read_terminal'],
  // Claude's own pages and documents. Other people can write in those that are shared.
  [READ, 'mcp__claude-artifacts__guide mcp__claude_ai_Claude_Docs__guide'],
  [WEB, 'mcp__claude-artifacts__list_artifacts mcp__claude-artifacts__read_artifact mcp__claude-artifacts__get_artifact mcp__claude-artifacts__list_files mcp__claude_ai_Claude_Docs__read mcp__claude-code-remote__list_events'],
  [EXEC, 'mcp__claude-artifacts__publish_files mcp__claude-artifacts__publish_version mcp__claude-artifacts__edit_version mcp__claude-artifacts__create_from_type mcp__claude_ai_Claude_Docs__update mcp__claude_ai_Claude_Docs__batch'],
  [WEB, 'mcp__plugin_claude-platform_docs__search_docs mcp__plugin_claude-platform_docs__get_doc mcp__plugin_claude-platform_docs__get_navigation mcp__plugin_claude-platform_docs__get_api_endpoint'],
  // Claude Code: other sessions, timers, and messages to the person or to another agent.
  [READ, 'ListAgents CronList ListMcpResourcesTool'],
  [WEB, 'ReadMcpResourceTool'],
  [EXEC, 'SendMessage ScheduleWakeup CronCreate CronDelete PushNotification SendUserFile'],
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
  const e = operator.get(tool) ?? (profile === undefined ? (tool.startsWith(CHROME) || tool === `${PANE}computer` ? chromeRule(tool, args) : DEFAULTS.get(tool)) : PROFILES.get(profile) ?? (OWN_TOOLS.split(' ').includes(tool) ? DEFAULTS.get(tool) : undefined))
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
