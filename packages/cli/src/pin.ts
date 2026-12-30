// SPDX-License-Identifier: Apache-2.0
// `airlock pin`: a local relay in front of one MCP server. A person approves the server's tools once; after that, a tool whose
// name, description, parameters or hints differ from what was approved is taken out of the list, and calls to it are refused.
// It compares what the server says about its tools. It cannot see a server that behaves differently behind the same words.
import { spawn, type ChildProcess } from 'node:child_process'
import { createInterface } from 'node:readline/promises'
import type { Readable } from 'node:stream'
import { canonicalStringify } from '../../../src/lib/crypto'
import { sha256 } from './context'
import { err, oneLine, out } from './io'
import { confirmed, hasPasskeys } from './passkey'
import { readPin, writePin, type Definitions } from './state'

const MAX_LINE = 64 * 1024 * 1024
/** Not a legal tool name, so no tool can take its place. */
const INSTRUCTIONS = '(server instructions)'
/** Stands where a definition would. Never approved. */
const TWICE = 'listed twice'
type Json = Record<string, unknown>
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v)

/** Lines end at \n only: readline would also split inside a JSON string that holds U+2028. */
async function* lines(from: Readable): AsyncGenerator<string> {
  let parts: Buffer[] = []
  let size = 0
  for await (const chunk of from) {
    let rest = chunk as Buffer
    for (let at = rest.indexOf(10); at !== -1; at = rest.indexOf(10)) {
      yield Buffer.concat([...parts, rest.subarray(0, at)]).toString('utf8')
      parts = []
      size = 0
      rest = rest.subarray(at + 1)
    }
    size += rest.length
    if (size > MAX_LINE) throw new Error('a message is too large')
    parts.push(rest)
  }
}

function start(command: string, args: readonly string[]): ChildProcess {
  const stdio: ['pipe', 'pipe', 'inherit'] = ['pipe', 'pipe', 'inherit']
  if (process.platform !== 'win32' || /(^|[\\/])node$|\.exe$/i.test(command)) return spawn(command, args, { stdio, windowsHide: true })
  // npx and the like are .cmd files, which only cmd.exe can start. Inside quotes it still reads these characters itself.
  const all = [command, ...args]
  if (all.some((a) => /["%!\r\n]/.test(a))) throw new Error('on Windows, the server command cannot contain " % or !')
  // A plain word stays unquoted: a .cmd file that is found by a quoted name looks for its own files in the wrong folder.
  const word = (a: string): string => (/^[\w.:\\/@=+-]+$/.test(a) ? a : `"${a}"`)
  return spawn(process.env.ComSpec ?? 'cmd.exe', ['/d', '/s', '/c', `"${all.map(word).join(' ')}"`], { stdio, windowsHide: true, windowsVerbatimArguments: true })
}

async function relay(name: string, command: string, args: readonly string[]): Promise<number> {
  const approved = (): Definitions => readPin(name, 'approved') ?? {}
  approved() // A damaged file stops here, before the server starts.
  const child = start(command, args)
  const send = (message: unknown): void => void process.stdout.write((typeof message === 'string' ? message : JSON.stringify(message)) + '\n')
  /** Requests the client is waiting on. A response to anything else is dropped. */
  const waiting = new Map<unknown, { method: string; firstPage: boolean }>()
  /** What the server last said about each tool, and its instructions. */
  let live: Definitions = {}
  let instructions: Definitions = {}
  const matches = (item: string, text: string): boolean => {
    const a = approved()
    return text !== TWICE && Object.hasOwn(a, item) && a[item] === text
  }

  function fromClient(line: string): void {
    const m: unknown = JSON.parse(line)
    // Batches left the MCP specification, and a call inside one must not go around the check.
    if (!isObject(m)) throw new Error('the client sent a message that is not one JSON object')
    if (typeof m.method === 'string' && m.id !== undefined) {
      const params = isObject(m.params) ? m.params : {}
      if (m.method === 'tools/call') {
        const tool = params.name
        const ok = typeof tool === 'string' && Object.hasOwn(live, tool) && matches(tool, live[tool]!)
        if (!ok) {
          const text = `AirLock refused this call: the tool "${oneLine(String(tool))}" is not one a person approved, or it has changed since. Only a person can approve it, by running this in a terminal: airlock-mcp pin approve ${name}`
          return send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text }], isError: true } })
        }
      }
      waiting.set(m.id, { method: m.method, firstPage: params.cursor === undefined })
    } else if (m.method === 'tools/call') return
    child.stdin!.write(line + '\n')
  }

  function fromServer(line: string): void {
    const m: unknown = JSON.parse(line)
    if (!isObject(m)) throw new Error('the server sent a message that is not one JSON object')
    if (typeof m.method === 'string') {
      if ('result' in m || 'error' in m) throw new Error('the server sent a message that is both a request and a response')
      // Nothing it listed before counts until the client has asked for the list again.
      if (m.method === 'notifications/tools/list_changed') live = {}
      return send(line)
    }
    const request = waiting.get(m.id)
    if (!request) return
    waiting.delete(m.id)
    if (!isObject(m.result)) return send(line)
    if (typeof m.result.instructions === 'string') {
      const text = canonicalStringify(m.result.instructions)
      instructions = { [INSTRUCTIONS]: text }
      if (!matches(INSTRUCTIONS, text)) {
        const { instructions: _, ...rest } = m.result
        err(`airlock pin: held back the instructions of ${name}, which are new or changed\n`)
        return send({ ...m, result: rest })
      }
    }
    if (request.method !== 'tools/list') return send(line)
    if (!Array.isArray(m.result.tools)) throw new Error('the server sent a tool list that is not a list')
    if (request.firstPage) live = {}
    const twice = new Set<string>()
    const listed: [string, Json][] = []
    for (const tool of m.result.tools as unknown[]) {
      if (!isObject(tool) || typeof tool.name !== 'string') continue
      if (Object.hasOwn(live, tool.name)) twice.add(tool.name)
      live = { ...live, [tool.name]: canonicalStringify(tool) }
      listed.push([tool.name, tool])
    }
    // Two tools with one name: the client may show either.
    for (const tool of twice) live = { ...live, [tool]: TWICE }
    const good = listed.filter(([tool]) => matches(tool, live[tool]!))
    // Only a whole list is kept for a person to look at.
    if (typeof m.result.nextCursor !== 'string') writePin(name, 'seen', { ...instructions, ...live })
    if (good.length < listed.length) err(`airlock pin: held back ${listed.length - good.length} of ${listed.length} tools of ${name}, which are new or changed. To look at them and approve: airlock-mcp pin approve ${name}\n`)
    // Written out again, so the client reads exactly what was compared.
    send({ ...m, result: { ...m.result, tools: good.map(([, tool]) => tool) } })
  }

  const pump = async (from: Readable, handle: (line: string) => void): Promise<void> => {
    for await (const line of lines(from)) if (line.trim()) handle(line)
  }
  return new Promise((resolve) => {
    let done = false
    const finish = (code: number): void => {
      done = true
      // The client may still hold its end open, which would keep this process alive.
      process.stdin.destroy()
      resolve(code)
    }
    const stop = (e: unknown): void => {
      if (done) return
      err(`airlock pin: stopped ${name}: ${oneLine((e as Error).message)}\n`)
      child.stdin!.destroy()
      child.kill()
      finish(1)
    }
    child.on('error', stop)
    child.stdin!.on('error', () => undefined)
    child.on('close', (code) => done || finish(code ?? 1))
    pump(process.stdin, fromClient).then(() => child.stdin!.end(), stop)
    pump(child.stdout!, fromServer).catch(stop)
  })
}

// ---------------------------------------------------------------- for the person

const hash = (text: string): string => sha256(text).slice(0, 12)
/** Shows characters that a terminal would hide or act on, so nothing in a description goes unseen. */
export const visible = (text: string): string => text.replace(/[^\P{C}\n]|[\ufe00-\ufe0f]|[\u2028\u2029\u115f\u1160\u3164\uffa0]|[\u{e0100}-\u{e01ef}]/gu, (c) => `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`)
const pretty = (text: string): string[] => {
  const value: unknown = text === TWICE ? text : JSON.parse(text)
  // Lines of a description stay separate lines, so a change shows up where it is.
  return visible(JSON.stringify(value, null, 2).replace(/\\n/g, '\n')).split('\n')
}
function changes(before: string, after: string): string {
  const [a, b] = [pretty(before), pretty(after)]
  return [...a.filter((l) => !b.includes(l)).map((l) => `    - ${l.trim()}`), ...b.filter((l) => !a.includes(l)).map((l) => `    + ${l.trim()}`)].join('\n') || '    only the order of its lines changed'
}

function compare(name: string): { seen: Definitions; fresh: string[]; changed: string[]; gone: string[]; approved: Definitions } {
  const seen = readPin(name, 'seen')
  if (!seen) throw new Error(`AirLock has not seen the tools of "${oneLine(name)}" yet. Start your agent with it once, then run this again`)
  const approved = readPin(name, 'approved') ?? {}
  const items = Object.keys(seen).sort()
  return {
    seen,
    approved,
    fresh: items.filter((i) => !Object.hasOwn(approved, i)),
    changed: items.filter((i) => Object.hasOwn(approved, i) && approved[i] !== seen[i]),
    gone: Object.keys(approved).filter((i) => !Object.hasOwn(seen, i)).sort(),
  }
}

function show(name: string, tool: string | undefined): boolean {
  const { seen, approved, fresh, changed, gone } = compare(name)
  if (tool !== undefined) {
    if (!Object.hasOwn(seen, tool)) throw new Error(`"${oneLine(tool)}" is not in the last list from ${name}`)
    out(`${pretty(seen[tool]!).join('\n')}\n`)
    return true
  }
  const same = Object.keys(seen).length - fresh.length - changed.length
  out(`${name}: ${same} approved and unchanged, ${changed.length} changed, ${fresh.length} new, ${gone.length} approved but not in this list\n`)
  for (const i of changed) out(`\n  changed: ${visible(i)}  ${hash(approved[i]!)} -> ${hash(seen[i]!)}\n${changes(approved[i]!, seen[i]!)}\n`)
  if (fresh.length) out('\n')
  for (const i of fresh) {
    const value: unknown = seen[i] === TWICE ? 'listed twice by the server' : JSON.parse(seen[i]!)
    const text = visible(oneLine(typeof value === 'string' ? value : isObject(value) && typeof value.description === 'string' ? value.description : ''))
    out(`  new: ${visible(i)}  ${hash(seen[i]!)}  ${text.slice(0, 110)}${text.length > 110 ? '...' : ''}\n`)
  }
  if (fresh.length) out(`\nTo read all of one: airlock-mcp pin show ${name} <tool>\n`)
  return changed.length + fresh.length === 0
}

async function approve(name: string): Promise<number> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error('a person has to run this in a terminal')
  const { seen, approved } = compare(name)
  if (show(name, undefined)) {
    out('Nothing to approve.\n')
    return 0
  }
  if (hasPasskeys()) await confirmed({ v: 1, kind: 'pin.approve', name, list: hash(JSON.stringify(seen)) }, 'Approve these tools?', { facts: [['Server', name], ['Tools', Object.keys(seen).join(', ')]], means: 'Your terminal shows what changed.' })
  else {
    const ask = createInterface({ input: process.stdin, output: process.stdout })
    const answer = await ask.question(`\nTo approve this list, type ${name}: `)
    ask.close()
    if (answer.trim() !== name) {
      out('Not approved. Nothing changed.\n')
      return 1
    }
  }
  // What was shown, even if a newer list has arrived since. A name listed twice stays refused. Earlier approvals stay,
  // because a server can offer each client a different list.
  writePin(name, 'approved', Object.fromEntries(Object.entries({ ...approved, ...seen }).filter(([, text]) => text !== TWICE)))
  out('Approved. Reconnect the server in your agent to load the tools.\n')
  return 0
}

export async function runPin(args: readonly string[]): Promise<number> {
  const [verb, name = '', ...rest] = args
  const named = /^[a-z0-9][a-z0-9_-]{0,63}$/.test(name)
  try {
    if (verb === 'run' && named && rest[0] === '--' && rest[1]) return await relay(name, rest[1], rest.slice(2))
    if (verb === 'show' && named && rest.length <= 1) {
      show(name, rest[0])
      return 0
    }
    if (verb === 'approve' && named && rest.length === 0) return await approve(name)
  } catch (e) {
    err(`airlock pin: ${(e as Error).message}\n`)
    return 1
  }
  err('airlock pin: expected: npx @victorydriveventures/airlock-mcp pin (run <name> -- <server command> | show <name> [tool] | approve <name>), with a name in small letters, digits, - and _\n')
  return 2
}
