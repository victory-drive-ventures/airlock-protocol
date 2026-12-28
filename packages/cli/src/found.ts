// SPDX-License-Identifier: Apache-2.0
// `airlock service found`: which MCP servers the agents on this computer already have, and which of them AirLock has rules for. It
// reads names, addresses and commands from their settings, never keys, headers or variables, and starts nothing.
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { LOCAL_SERVERS } from '../../../src/lib/localServers'
import { SERVICES, type Service } from '../../../src/lib/services'

export const ALL: readonly Service[] = [...SERVICES, ...LOCAL_SERVERS]
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

export interface Server {
  /** As the agent writes it in the names of its tools. */
  readonly name: string
  readonly url?: string
  readonly words?: readonly string[]
}
export interface Found extends Server {
  /** The service whose server this is, by its address or its package. */
  readonly service?: Service
  /** It has the name of a service, but goes somewhere else. */
  readonly posesAs?: Service
}

/** The package a command starts, without its version. */
function packageOf(words: readonly string[]): string | undefined {
  const at = words.findIndex((w) => /(?:^|[\\/])(?:npx|uvx|bunx|pnpx)(?:\.cmd|\.exe)?$/i.test(w))
  if (at === -1) return
  const rest = words.slice(at + 1)
  const from = rest.indexOf('--from')
  const named = from !== -1 ? rest[from + 1] : rest.filter((_, i) => !/^--?(?:python|p|package)$/.test(rest[i - 1] ?? '')).find((w) => !w.startsWith('-'))
  return named?.replace(/(?<=.)@[\w.^~-]+$/, '').toLowerCase()
}
const hostOf = (url: string): string | undefined => (URL.canParse(url) && new URL(url).protocol === 'https:' ? new URL(url).host : undefined)

function serviceOf(s: Server): Service | undefined {
  if (s.url !== undefined) {
    const host = hostOf(s.url)
    // Some services give each customer an address of its own, written YOUR_NAME.service.com in the list.
    const same = host === undefined ? [] : ALL.filter((x) => hostOf(x.at) === host || (/^your_[^.]*(?=\.)/.test(hostOf(x.at) ?? '') && host.endsWith(hostOf(x.at)!.replace(/^your_[^.]*/, ''))))
    return same.find((x) => x.id === s.name) ?? same[0]
  }
  const started = s.words && packageOf(s.words)
  return started === undefined ? undefined : ALL.find((x) => !x.at.startsWith('https:') && packageOf(x.at.split(' ')) === started)
}

const toolName = (name: string): string => name.replace(/[^\w-]/g, '_')
function fromJson(v: unknown): Server[] {
  return !isObject(v) ? [] : Object.entries(v).flatMap(([name, s]): Server[] => {
    if (!isObject(s) || name === 'airlock') return []
    const url = [s.url, s.serverUrl, s.httpUrl].find((u): u is string => typeof u === 'string')
    if (url !== undefined) return [{ name: toolName(name), url }]
    const command = Array.isArray(s.command) ? s.command : [s.command, ...(Array.isArray(s.args) ? s.args : [])]
    return command.every((w): w is string => typeof w === 'string') ? [{ name: toolName(name), words: command }] : []
  })
}
/** Codex writes `[mcp_servers.name]`, with `url`, or `command` and `args`, below it. */
function fromToml(text: string): Server[] {
  return text.split(/^(?=\s*\[)/m).flatMap((part): Server[] => {
    const name = /^\s*\[mcp_servers\.(?:"([^"]+)"|([\w-]+))\]/.exec(part)
    if (!name) return []
    const value = (key: string): string | undefined => new RegExp(`^\\s*${key}\\s*=\\s*["']([^"']*)["']`, 'm').exec(part)?.[1]
    const args = [...(/^\s*args\s*=\s*\[([^\]]*)\]/m.exec(part)?.[1] ?? '').matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]!)
    const [url, command] = [value('url'), value('command')]
    return fromJson({ [name[1] ?? name[2]!]: url === undefined ? { command, args } : { url } })
  })
}

/** Every server in the settings of the agents here: for all projects, for each project, and in this folder. */
export function findServers(home = homedir(), cwd = process.cwd()): { found: Found[]; unread: string[] } {
  const all: Server[] = []
  const unread: string[] = []
  const look = (file: string, take: (text: string) => Server[]): void => {
    if (!existsSync(file)) return
    try {
      const text = readFileSync(file, 'utf8').replace(/^\uFEFF/, '')
      if (text.trim()) all.push(...take(text))
    } catch {
      unread.push(file)
    }
  }
  const servers = (text: string): Server[] => fromJson((JSON.parse(text) as { mcpServers?: unknown }).mcpServers)
  const own = process.env.CLAUDE_CONFIG_DIR?.trim()
  look(own ? join(own, '.claude.json') : join(home, '.claude.json'), (text) => {
    const v = JSON.parse(text) as Record<string, unknown>
    // Connected on claude.ai: the name is Anthropic's, and there is no address here.
    const online = Array.isArray(v.claudeAiMcpEverConnected) ? v.claudeAiMcpEverConnected.filter((n): n is string => typeof n === 'string') : []
    return [...fromJson(v.mcpServers), ...(isObject(v.projects) ? Object.values(v.projects).flatMap((p) => (isObject(p) ? fromJson(p.mcpServers) : [])) : []), ...online.map((n) => ({ name: toolName(n) }))]
  })
  look(join(process.env.CODEX_HOME?.trim() || join(home, '.codex'), 'config.toml'), fromToml)
  look(join(home, '.copilot/mcp-config.json'), servers)
  look(join(home, '.gemini/config/mcp_config.json'), servers)
  look(join(cwd, '.mcp.json'), servers)
  look(join(cwd, '.cursor/mcp.json'), servers)
  const seen = new Map<string, Found>()
  for (const s of all) {
    const service = s.url === undefined && s.words === undefined ? ALL.find((x) => s.name === `claude_ai_${toolName(x.name)}`) : serviceOf(s)
    const posesAs = service ? undefined : ALL.find((x) => x.id === s.name)
    // One name can stand for two servers in two projects. The one that AirLock does not know decides.
    const before = seen.get(s.name)
    if (!before || (before.service && service?.id !== before.service.id)) seen.set(s.name, { ...s, ...(service && { service }), ...(posesAs && { posesAs }), ...(before?.service && service && service.id !== before.service.id && { service: undefined, posesAs: before.service }) })
  }
  return { found: [...seen.values()].sort((a, b) => a.name.localeCompare(b.name)), unread }
}
