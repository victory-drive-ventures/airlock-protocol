// SPDX-License-Identifier: Apache-2.0
// The walls: Claude Code's own sandbox, set up so that a command cannot reach AirLock, an agent's settings or a site that nobody
// allowed, however it is written. Claude Code builds the walls. AirLock turns them on, tries them, and looks before every command whether
// they still stand: the settings of a project count for more than a person's own, so a project could take them down. The commands that a person runs are in wallssetup.ts, so that the hook does not load them.
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { oneLine } from './io'
import { readWalls, stateDir } from './state'

export const RUN = 'npx @victorydriveventures/airlock-mcp walls'
const OTHERS = ['.claude', '.claude.json', '.codex', '.copilot', '.gemini', '.grok', '.devin', '.cursor']
/** The tools whose commands Claude Code runs inside. */
export const INSIDE: ReadonlySet<string> = new Set(['Bash', 'PowerShell', 'Monitor'])

export type Json = Record<string, unknown>
export const isObject = (v: unknown): v is Json => v !== null && typeof v === 'object' && !Array.isArray(v)
export const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])
export const part = (v: Json, key: string): Json => (isObject(v[key]) ? v[key] : {})

export const claudeDir = (): string => process.env.CLAUDE_CONFIG_DIR?.trim() || join(homedir(), '.claude')
export const settingsFile = (): string => join(claudeDir(), 'settings.json')

/** What AirLock needs in Claude Code's settings, on top of what the person already has there. */
export function withWalls(old: unknown, sites: readonly string[], home = homedir(), state = stateDir(), config = claudeDir()): Json {
  const before = isObject(old) ? old : {}
  const files = part(before, 'filesystem'), net = part(before, 'network')
  return {
    ...before,
    enabled: true,
    // Without the walls, no command runs at all.
    failIfUnavailable: true,
    // Claude Code may ask to run a command outside. AirLock then asks a person, every time.
    allowUnsandboxedCommands: true,
    filesystem: { ...files, denyWrite: [...new Set([...list(files.denyWrite), state, config, ...OTHERS.map((f) => join(home, f))])] },
    network: { ...net, strictAllowlist: true, allowedDomains: [...new Set([...list(net.allowedDomains), ...sites])] },
  }
}

/** What in the person's own settings leaves a hole, in words, or nothing. */
export function hole(sandbox: unknown, state = stateDir()): string | undefined {
  if (!isObject(sandbox) || sandbox.enabled !== true) return 'the sandbox is off in your Claude Code settings'
  if (sandbox.failIfUnavailable !== true) return 'your Claude Code settings let commands run when the sandbox cannot start'
  if (list(sandbox.excludedCommands).length) return 'your Claude Code settings name commands that run outside the sandbox (excludedCommands)'
  const files = part(sandbox, 'filesystem'), net = part(sandbox, 'network')
  if (files.disabled === true || !list(files.denyWrite).includes(state)) return 'your Claude Code settings no longer keep commands out of AirLock\'s folder'
  if (net.strictAllowlist !== true) return 'your Claude Code settings no longer keep commands to the sites that you allowed'
  return
}

/** Whether the settings of a project only make the walls stricter. A project is not asked: it can come from anyone. */
export function onlyStricter(sandbox: unknown): boolean {
  if (sandbox === undefined) return true
  if (!isObject(sandbox)) return false
  return Object.entries(sandbox).every(([key, v]) => {
    if (key === 'enabled' || key === 'failIfUnavailable') return v === true
    if (key === 'autoAllowBashIfSandboxed' || key === 'allowUnsandboxedCommands') return typeof v === 'boolean'
    if (key === 'excludedCommands') return Array.isArray(v) && v.length === 0
    if (key === 'filesystem') return isObject(v) && Object.keys(v).every((k) => k === 'denyRead' || k === 'denyWrite')
    return key === 'network' && isObject(v) && Object.keys(v).every((k) => k === 'deniedDomains')
  })
}

/** The settings files of the project that a session works in: of the folder it started in, and of every folder around this one. */
function projectFiles(cwd: unknown): string[] {
  const dirs = new Set<string>()
  for (const from of [process.env.CLAUDE_PROJECT_DIR?.trim(), cwd]) {
    if (typeof from !== 'string' || !from) continue
    for (let d = resolve(from); ; d = dirname(d)) {
      dirs.add(d)
      if (dirname(d) === d) break
    }
  }
  const own = resolve(claudeDir())
  return [...dirs].map((d) => join(d, '.claude')).filter((d) => resolve(d) !== own).flatMap((d) => [join(d, 'settings.json'), join(d, 'settings.local.json')])
}

export const settings = (file: string): Json => {
  const v = JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, '') || '{}') as unknown
  if (!isObject(v)) throw new Error(`${file} holds no settings`)
  return v
}

/**
 * For a command of Claude Code, once a person turned the walls on: why it must not run (`down`), or that it asks to run `outside`.
 * Everything that cannot be read counts as down.
 */
export function wallsFor(app: string | undefined, tool: string, args: unknown, cwd: unknown): { down: string } | 'outside' | undefined {
  if (app !== 'claude-code' || !INSIDE.has(tool) || !readWalls()) return
  let why: string | undefined
  try {
    why = hole(existsSync(settingsFile()) ? settings(settingsFile()).sandbox : undefined)
  } catch {
    why = 'your Claude Code settings cannot be read'
  }
  if (why) return { down: `The walls are on in AirLock, but ${why}. No command runs until a person turns them on again: ${RUN} on` }
  for (const file of projectFiles(cwd)) {
    if (!existsSync(file)) continue
    let fine = false
    try {
      fine = onlyStricter(settings(file).sandbox)
    } catch {
      /* Not readable, so nobody knows what it changes. */
    }
    if (!fine) return { down: `The walls are on in AirLock, but this project's own settings weaken Claude Code's sandbox, or cannot be read: ${oneLine(file)}. No command runs here until a person removes "sandbox" from that file` }
  }
  return isObject(args) && args.dangerouslyDisableSandbox === true ? 'outside' : undefined
}
