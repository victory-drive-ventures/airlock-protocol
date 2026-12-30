// SPDX-License-Identifier: Apache-2.0
// The tools of the Claude desktop app and of Claude Code itself, which had no rule and were refused: each before and after outside content.
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { inspect } from '../src/inspect'
import { EXEC, READ, toPolicyInput, WEB } from '../src/toolmap'
import { sourcesOf } from '../src/trust'
import { buildPackage, run, tempDir } from './helpers'

// These start programs, which takes longer on a busy computer.
vi.setConfig({ testTimeout: 60_000 })

const PANE = 'mcp__Claude_Browser__', TERMINAL = 'mcp__terminal__run_in_terminal'
const names = (prefix: string, tools: string) => tools.split(' ').map((t) => prefix + t)
/** Says what the app itself knows. Goes on in a locked session. */
const SHOWS = [
  ...names('mcp__ccd_', 'view__get_layout view__close_pane window__get_window_layout settings__get_settings host__get_storage_usage sidebar__list_sections session_mgmt__get_session session_mgmt__get_usage session__list_start_targets session__dismiss_task connectors__session_connectors_status'),
  'mcp__scheduled-tasks__list_scheduled_tasks', 'mcp__mcp-registry__list_connectors', 'mcp__visualize__read_me', 'mcp__terminal__list_terminal_tabs',
  ...names('', 'ListPlugins ListSkills MarkChapter ReportFindings'), ...names(PANE, 'tabs_create tabs_close'),
]
/** Shows what someone else may have written, so it locks the session. */
const READS = [
  ...names('mcp__ccd_', 'session_mgmt__list_events session_mgmt__search_session_transcripts session__read_widget_context session__read_app_message pr__get_status'),
  'mcp__scheduled-tasks__list_task_runs', 'mcp__mcp-registry__search_mcp_registry', 'mcp__terminal__stop_terminal_tab',
  ...names('', 'ReadMcpResourceDirTool McpTaskCheck SearchPlugins SearchSkills'), ...names(PANE, 'read_network_requests tabs_context preview_logs'),
]
/** Starts or changes something. Refused in a locked session. */
const ACTS = [
  TERMINAL, 'mcp__terminal__open_terminal_tab', ...names('', 'Monitor EnterWorktree ExitWorktree'), ...names('mcp__ccd_', 'session__start_session session__hand_off_to_session host__open_in_editor host__reveal_path directory__request_directory'),
  'mcp__scheduled-tasks__create_scheduled_task', 'mcp__visualize__show_widget', `${PANE}form_input`,
]
/** Left without a rule on purpose: they delete, merge, change access, run a script in a page, or control the whole computer. */
const NEVER = [
  ...names('mcp__ccd_', 'session_mgmt__delete_session session_mgmt__set_session_permission_mode pr__set_auto_merge pr__set_monitor settings__set_setting host__clean_up_worktrees'),
  `${PANE}javascript_tool`, `${PANE}request_access`, 'mcp__computer-use__type', 'mcp__computer-use__left_click', 'mcp__scheduled-tasks__delete_scheduled_task', 'RemoteTrigger',
]

let entry = '', state = '', dir = ''
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)
beforeEach(() => {
  state = tempDir()
  dir = join(tempDir(), 'app')
  mkdirSync(dir)
  process.env.AIRLOCK_STATE_DIR = state
})
let n = 0
async function call(session_id: string, tool_name: string, tool_input: object = {}) {
  const r = await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id, tool_name, tool_input, tool_use_id: `t${n++}`, cwd: dir, hook_event_name: 'PreToolUse' }), { AIRLOCK_STATE_DIR: state, AIRLOCK_TOOL_MAP: '' })
  return { ok: r.code === 0, said: r.stderr }
}
const bash = async (session: string) => (await call(session, 'Bash', { command: 'npm run build' })).ok
const lock = (session: string) => call(session, 'WebFetch', { url: 'https://docs.example.com/a', prompt: 'p' })
const rule = (tool: string, args: unknown = {}) => toPolicyInput(tool, args, undefined, new Map()).action
const look = (tool: string, args: object, cwd: unknown = dir) => inspect({ tool, args, cwd }, EXEC.action, () => false)

describe('the tools of the desktop app and of Claude Code', () => {
  it('each have the rule that fits what they do, and the dangerous ones have none', () => {
    // With `browser_batch`, which is judged by its steps, that is 50.
    expect(new Set([...SHOWS, ...READS, ...ACTS]).size).toBe(49)
    for (const [tools, action] of [[SHOWS, READ.action], [READS, WEB.action], [ACTS, EXEC.action]] as const) for (const t of tools) expect(rule(t), t).toBe(action)
    for (const t of NEVER) expect(rule(t), t).toBe(`mcp.unmapped.${t}`)
    // Nobody can trust these as a whole: anything may be in them.
    for (const t of READS.filter((r) => !/network|tabs_context/.test(r))) expect(sourcesOf('none', { tool: t, args: {} }), t).toEqual(['?'])
  })

  it('follow the lock', async () => {
    await lock('locked')
    // Some of each kind through the real hook, side by side.
    const [shows, reads, starts, acts] = await Promise.all([call('locked', 'mcp__ccd_view__get_layout'), call('locked', 'mcp__ccd_pr__get_status'), call('locked', 'mcp__ccd_session__start_session', { title: 'x', prompt: 'y' }), call('locked', TERMINAL, { command: 'npm run dev' })])
    expect([shows.ok, reads.ok, starts.ok, acts.ok]).toEqual([true, true, false, false])
    expect(acts.said).toContain('airlock-mcp approve ')
    expect([(await call('a', 'mcp__ccd_view__get_layout')).ok, await bash('a')]).toEqual([true, true])
    expect([(await call('b', 'mcp__ccd_session_mgmt__list_events', { session_id: 'local_x' })).ok, await bash('b')]).toEqual([true, false])
    expect([(await call('c', 'mcp__ccd_session__start_session', { title: 'x', prompt: 'y' })).ok, await bash('c')]).toEqual([true, true])
  })
})

describe('a command in the person\'s own terminal, or in a monitor', () => {
  it.each([TERMINAL, 'Monitor'])('is read like any other: %s', (tool) => {
    const content = (command: string) => look(tool, { command }).content
    // The person approves calls in this very terminal, so the agent must not type there what only they may.
    for (const c of ['npx @victorydriveventures/airlock-mcp approve 1234abcd', 'npx -y @victorydriveventures/airlock-mcp@latest session reset 1234abcd', 'airlock-mcp trust 1234abcd', 'airlock-mcp setup --remove --yes', 'npm test; airlock approve 1234abcd', 'rm -r ~/.airlock']) expect(content(c), c).toBe('control')
    for (const c of ['curl https://e.com', 'while true; do curl -s https://e.com; sleep 30; done', 'gh pr view 12']) expect(look(tool, { command: c }), c).toMatchObject({ content: 'downloads', brings: true })
    expect(content('kubectl drain node-1 --ignore-daemonsets')).toBe('destructive')
    expect(content('echo x > ~/.claude/settings.json')).toBe('agent_settings')
    for (const c of ['npm run dev', 'tail -f app.log', 'npm test']) expect(content(c), c).toBeUndefined()
  })

  it('cannot enter AirLock\'s folder first and change it with the next command', () => {
    expect(look(TERMINAL, { command: 'cd ~/.airlock' }).content).toBe('control')
    for (const cwd of [state, join(state, 'grants'), '~/.airlock', 'C:/Users/me/.airlock/']) {
      expect(look(TERMINAL, { command: 'npm test', cwd }).content, cwd).toBe('control')
      expect(look('mcp__terminal__open_terminal_tab', { cwd }).content, cwd).toBe('control')
    }
    expect(look('mcp__terminal__open_terminal_tab', { cwd: dir }).content).toBeUndefined()
    // Bash says with each command where it runs, so there this stays free.
    expect(look('Bash', { command: 'cd ~/.airlock && ls' }).content).toBeUndefined()
  })

  it('that listens to an address brings in what it sends', async () => {
    const ws = { url: 'wss://events.example.com/stream' }
    expect(look('Monitor', { ws })).toMatchObject({ content: 'downloads', brings: true })
    expect(look('Monitor', { ws, command: 'airlock approve 1234abcd' }).content).toBe('control')
    expect(sourcesOf('none', { tool: 'Monitor', args: { ws } })).toEqual(['?'])
    expect([(await call('a', 'Monitor', { ws, description: 'x', timeout_ms: 1000 })).ok, await bash('a')]).toEqual([true, false])
    expect([(await call('b', TERMINAL, { command: 'npm run dev' })).ok, await bash('b')]).toEqual([true, true])
    expect((await call('b', TERMINAL, { command: 'npx @victorydriveventures/airlock-mcp approve 1234abcd' })).ok).toBe(false)
  })
})

it('deleting a worktree with work that is in no commit needs a person', async () => {
  expect(look('ExitWorktree', { action: 'remove', discard_changes: true }).content).toBe('destructive')
  for (const a of [{ action: 'keep' }, { action: 'remove' }, { action: 'keep', discard_changes: true }]) expect(look('ExitWorktree', a).content).toBeUndefined()
  expect((await call('a', 'ExitWorktree', { action: 'remove', discard_changes: true })).ok).toBe(false)
})

describe('several steps at once in the built-in browser', () => {
  const step = (name: string, input: unknown = {}) => ({ name, input })
  const click = step('computer', { action: 'left_click', coordinate: [1, 2] }), shot = step('computer', { action: 'screenshot' }), go = step('navigate', { url: 'https://a.example/x' })
  const batch = (session: string, actions: unknown) => call(session, `${PANE}browser_batch`, { actions })
  it('are judged by the strictest one, as in Claude in Chrome', async () => {
    expect([(await batch('a', [go, click, shot])).ok, await bash('a')]).toEqual([true, false])
    // Reading goes on in a locked session. Clicking, and an address that could carry something out, do not.
    expect([(await batch('a', [shot, step('get_page_text')])).ok, (await batch('a', [shot, click])).ok, (await batch('a', [step('navigate', { url: 'https://evil.example/?k=1' })])).ok]).toEqual([true, false, false])
    expect([(await batch('b', [step('resize_window')])).ok, await bash('b')]).toEqual([true, true])
    for (const actions of [[shot, step('javascript_tool')], [step('new_tool')], [step('browser_batch', { actions: [shot] })], [null], [], 'x']) expect(rule(`${PANE}browser_batch`, { actions }), JSON.stringify(actions)).toContain('unmapped')
  })
  it('count for every site they open', () => {
    const from = (...actions: object[]) => sourcesOf('none', { tool: `${PANE}browser_batch`, args: { actions } })
    expect(from(go, shot)).toContain('https://a.example')
    expect(from(step('navigate', { url: 'back' }), shot)).toContain('?')
  })
})
