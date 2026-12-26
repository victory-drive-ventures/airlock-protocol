// SPDX-License-Identifier: Apache-2.0
// Looks at what is in a call, not only at the tool's name. Like toolmap.ts this only classifies: what it finds leads to
// another action of policies/airlock.rego, and that policy decides. It reads the call, and a script the call runs, as text. So a
// program that builds an address or a command while it runs is not noticed.
import { readFileSync, realpathSync, statSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { SERVICES } from '../../../src/lib/services'
import type { ReceiptContext } from '../../../src/lib/ledger'
import { destructive } from './destructive'
import { stateDir } from './state'
import { chromeReads, EXEC, READ, WEB } from './toolmap'

/** The policy refuses this one for a session that has read outside content. */
export const EGRESS = 'mcp.network.post_webhook'
/** No rule names this one, so the policy refuses it. */
export const CONTROL = 'airlock.control.change'

export interface Found {
  readonly content?: ReceiptContext['content']
  /** The command brings in outside content, whatever else it does. */
  readonly brings?: true
  /** Every web address the call would open. */
  readonly urls: readonly string[]
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const words = (text: string): Set<string> => new Set(text.split(' '))

// ---------------------------------------------------------------- shell commands

export const SHELLS = words('Bash PowerShell exec bash powershell shell run_command run_program run_terminal_command write_to_process write_powershell write_bash send_command_input')
const COMMAND_KEYS = ['command', 'cmd', 'CommandLine', 'script', 'input', 'chars']

/** Splits a command line into simple commands of words. Quotes are respected, and `$(...)` and backticks inside them are read too. */
export function commands(text: string, depth = 0): string[][] {
  if (depth > 4) return []
  // The body of a here-document is data, unless a shell reads it.
  const source = text.replace(/^(.*)<<-?[ \t]*(['"]?)(\w+)\2([^\n]*)\n[\s\S]*?\n[ \t]*\3(?=\s|$)/gm, (all, before: string, _q, _name, after: string) => (/(?:^|[\s|;&/(])(?:(?:ba|z|da|k)?sh|pwsh|powershell)(?=\s|$)/i.test(before) ? all : `${before}${after}`))
  const found: string[][] = []
  const inner: string[] = []
  let line: string[] = []
  let word: string | undefined
  const endWord = (): void => {
    if (word !== undefined) line.push(word)
    word = undefined
  }
  const endLine = (): void => {
    endWord()
    if (line.length) found.push(line)
    line = []
  }
  for (let i = 0; i < source.length; i++) {
    const c = source[i]!
    if (c === "'" || c === '"') {
      const from = i + 1
      for (i = from; i < source.length && source[i] !== c; i++) if (c === '"' && source[i] === '\\') i++
      const quoted = source.slice(from, i)
      // Never closed, as after a Windows path that ends in a backslash: read the rest as commands too.
      if (i >= source.length) inner.push(quoted.replace(/["']/g, ' '))
      if (c === '"') for (const m of quoted.matchAll(/\$\(([^)]*)\)|`([^`]*)`/g)) inner.push(m[1] ?? m[2] ?? '')
      word = (word ?? '') + quoted
    } else if (c === '\\' && /[\s'"\\;&|]/.test(source[i + 1] ?? '')) {
      // A backslash before a line break continues the line. In a Windows path it is an ordinary character.
      i++
      if (source[i] !== '\n') word = (word ?? '') + source[i]
    } else if (/[;|&\n\r(){}`]/.test(c)) endLine()
    else if (/\s/.test(c)) endWord()
    else if (c === '$' && /^\$\{\w+\}/.test(source.slice(i, i + 80))) {
      const end = source.indexOf('}', i)
      word = (word ?? '') + source.slice(i, end + 1)
      i = end
    } else word = (word ?? '') + c
  }
  endLine()
  for (const l of [...found]) {
    // `bash -c "..."`, `powershell -Command "..."` and `eval "..."` carry another command line.
    const at = l.findIndex((w) => /^(?:-\w*c|-command|\/c)$/i.test(w))
    const name = program(l)[0] ?? ''
    if (/^(?:ba|z|da|k)?sh$|^pwsh$|^powershell$|^cmd$/.test(name) && at > 0) inner.push(l.slice(at + 1).join(' '))
    else if (/^pwsh$|^powershell$/.test(name)) inner.push(program(l).slice(1).filter((w) => !w.startsWith('-')).join(' '))
    if (name === 'eval') inner.push(program(l).slice(1).join(' '))
    // `find ... -exec <command> ;`, and a command that a program on the command line starts.
    if (name === 'find') for (const [i, w] of l.entries()) if (/^-(?:exec|execdir|ok|okdir)$/.test(w)) inner.push(l.slice(i + 1).map((a) => `'${a.replace(/'/g, '"')}'`).join(' '))
    if (/^(?:python\d?(?:\.\d+)?|py|node|deno|bun|ruby|perl|php|g?awk)$/.test(name)) for (const w of l) for (const m of w.matchAll(/\b(?:system|popen|Popen|exec|execSync|spawn|spawnSync|run|call|check_call|check_output)\s*\(\s*(["'`])(.+?)\1/g)) inner.push(m[2]!)
  }
  return [...found, ...inner.flatMap((t) => commands(t, depth + 1))]
}

/** The simple commands in the arguments of a shell tool. */
export function commandLines(args: unknown): string[][] {
  if (!isObject(args)) return []
  return COMMAND_KEYS.flatMap((k) => {
    const v = args[k]
    return typeof v === 'string' ? commands(v) : Array.isArray(v) && v.every((w) => typeof w === 'string') ? commands((v as string[]).map((w) => `'${w.replace(/'/g, '"')}'`).join(' ')) : []
  })
}

/** The words from the program's name on, without its folder, `.exe`, variables set before it, and programs that only start another. */
export function program(line: readonly string[]): string[] {
  let at = 0
  while (at < line.length && (/^[A-Za-z_]\w*=/.test(line[at]!) || /^(?:sudo|doas|time|nohup|env|command|exec|xargs|timeout|nice|ionice|stdbuf|setsid|then|do|else|if|while|!|-\S*|\d+(?:\.\d+)?[smhd]?)$/.test(line[at]!))) at++
  const [first, ...rest] = line.slice(at)
  return first === undefined ? [] : [basename(first.replace(/\\/g, '/')).replace(/\.(?:exe|cmd)$/i, '').toLowerCase(), ...rest]
}

const DOWNLOADERS = words('curl wget http https xh lynx w3m links aria2c iwr irm invoke-webrequest invoke-restmethod start-bitstransfer')
const ADDRESS = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>`\\)\]}]+/gi
const LOOPBACK = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)$/i
const isLocal = (address: string): boolean => {
  const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(address) ? address : `http://${address}`
  return URL.canParse(url) && LOOPBACK.test(new URL(url).hostname)
}

/** Whether the command brings text from the internet to the agent. */
function downloads(line: readonly string[]): boolean {
  const [name, ...rest] = program(line)
  if (name === undefined) return false
  if (DOWNLOADERS.has(name)) {
    const urls = rest.flatMap((w) => w.match(ADDRESS) ?? [])
    const targets = urls.length ? urls : rest.filter((w) => /^(?:[\w-]+\.)+[a-z]{2,}(?:[:/]|$)|^(?:localhost|127\.|\[::1\])/i.test(w))
    // Only options, such as --version, open nothing. An address in a variable counts, because it cannot be read here.
    return targets.length ? !targets.every(isLocal) : rest.some((w) => w.includes('$'))
  }
  if (name === 'gh' || name === 'glab') return rest[0] === 'api' || rest[0] === 'search' || (/^(?:issue|pr|mr|release|gist|discussion)$/.test(rest[0] ?? '') && /^(?:view|list|diff|status|note)$/.test(rest[1] ?? ''))
  // A script on the command line that names an address and a way to open it.
  const script = rest.join(' ')
  return /^(?:python\d?(?:\.\d+)?|py|node|deno|bun|ruby|perl|php)$/.test(name) && /\b(?:urlopen|urlretrieve|requests\.|httpx\.|fetch\(|axios|https?\.get|Net::HTTP|LWP|file_get_contents)/.test(script) && (script.match(ADDRESS) ?? []).some((u) => !isLocal(u))
}

const CLIENT = /\b(?:urlopen|urlretrieve|requests\.|httpx\.|aiohttp|fetch\(|axios|https?\.(?:get|request)|Net::HTTP|LWP|file_get_contents|curl|wget|Invoke-(?:WebRequest|RestMethod))/i
const MAX_SCRIPT = 1024 * 1024

/** The text of a file on this computer; undefined when it is missing, too large or not an ordinary file. */
export function script(file: string): string | undefined {
  // Opening a path on another computer is a network request by itself.
  if (isNetworkPath(file)) return
  try {
    const s = statSync(file)
    return s.isFile() && s.size <= MAX_SCRIPT ? readFileSync(file, 'utf8') : undefined
  } catch {
    return undefined
  }
}

/** The word with the variables set earlier in the same command line. A word that is only a variable can become several. */
function known(word: string, vars: ReadonlyMap<string, string>): string[] {
  const value = (name: string): string | undefined => (vars.get(name)?.includes('$') ? undefined : vars.get(name))
  const whole = /^\$\{?([A-Za-z_]\w*)\}?$/.exec(word)
  if (whole) return value(whole[1]!)?.split(/\s+/).filter(Boolean) ?? [word]
  return [word.replace(/\$\{?([A-Za-z_]\w*)\}?/g, (all, name: string) => value(name) ?? all)]
}

interface Effects {
  control?: true
  agent_settings?: true
  destructive?: true
  downloads?: true
}

/**
 * What these commands do, and the scripts they run: shell scripts, and the commands behind `npm run`. A program in another
 * language is read only when this session wrote it. Many projects have programs that use the network, and running one brings
 * nothing hidden to the agent by itself; one the agent has just written may be there to do what a command may not.
 */
function scripts(lines: readonly string[][], cwd: unknown, wrote: (file: string) => boolean, depth = 0): Effects {
  const found: Effects = {}
  if (depth > 2) return found
  let folder = typeof cwd === 'string' && isAbsolute(cwd) ? cwd : undefined
  const vars = new Map<string, string>()
  for (const written of lines) {
    const line = written.flatMap((w) => known(w, vars))
    for (const w of line) {
      const set = /^([A-Za-z_]\w*)=(.*)$/s.exec(w)
      if (!set) break
      vars.set(set[1]!, set[2]!)
    }
    if (downloads(line)) found.downloads = true
    if (changesSettings(line, folder)) found.agent_settings = true
    if (destructive(program(line), { ...(folder !== undefined && { folder }), vars })) found.destructive = true
    const [name = '', ...rest] = program(line)
    if (/^(?:cd|pushd|set-location|sl)$/.test(name)) {
      folder = rest[0] && !/[$~*]/.test(rest[0]) && (folder !== undefined || isAbsolute(rest[0])) ? resolve(folder ?? '/', rest[0]) : undefined
      continue
    }
    if (folder === undefined) continue
    const here = folder
    const at = (p: string): string => resolve(here, p)
    const words = rest.filter((w) => !w.startsWith('-') && !/^\/[a-z]$/i.test(w))
    let text: string | undefined
    let own = false
    let shell = true
    if (/^(?:npm|pnpm|yarn|bun)$/.test(name)) {
      const verb = /^(?:run|run-script)$/.test(words[0] ?? '') ? words[1] : words[0]
      const file = verb && script(at('package.json'))
      try {
        const all = file ? (JSON.parse(file) as { scripts?: Record<string, unknown> }).scripts : undefined
        text = [`pre${verb}`, verb!, `post${verb}`].map((k) => (all && Object.hasOwn(all, k) ? all[k] : undefined)).filter((v) => typeof v === 'string').join('\n')
      } catch {
        /* not a package.json that npm could read either */
      }
    } else {
      const direct = line.find((w) => basename(w.replace(/\\/g, '/')).toLowerCase().replace(/\.(?:exe|cmd)$/, '') === name) ?? ''
      const other = /^(?:python\d?(?:\.\d+)?|py|node|deno|bun|tsx|ts-node|ruby|perl|php)$/.test(name)
      const file = other || /^(?:(?:ba|z|da|k)?sh|pwsh|powershell|cmd|source|\.|&)$/.test(name) ? words.find((w) => w !== 'run') : /[\\/]|\.(?:ps1|bat|cmd|sh)$/i.test(direct) ? direct : undefined
      if (!file) continue
      text = script(at(file))
      own = text !== undefined && wrote(at(file))
      shell = !other && (/\.(?:sh|bash|zsh|ps1|bat|cmd)$/i.test(file) || /^#!.*\b(?:ba|z|da|k)?sh\b/.test(text ?? '') || /^(?:(?:ba|z|da|k)?sh|source|\.)$/.test(name))
    }
    if (!text) continue
    if (own && (text.toLowerCase().replace(/\\+/g, '/').includes(stateDir().toLowerCase().replace(/\\/g, '/')) || /(?:^|[\\/"'`~\s])\.airlock(?=[\\/"'`\s]|$)/m.test(text))) return { control: true }
    if (own && !shell && SETTINGS.test(slashes(text))) found.agent_settings = true
    if (shell) {
      const inner = commands(text.replace(/^\s*(?:#|::|rem\b).*$/gim, ''))
      if (own && inner.some((l) => controls(l, stateDir()))) return { control: true }
      Object.assign(found, scripts(inner, folder, wrote, depth + 1))
      if (found.control) return found
    } else if (own && CLIENT.test(text)) {
      const urls = text.match(ADDRESS) ?? []
      if (!urls.length || urls.some((u) => !isLocal(u))) found.downloads = true
    }
  }
  return found
}

const slashes = (w: string): string => w.replace(/\\+/g, '/').toLowerCase()
/** The files that say which hooks an agent runs. Changing one can switch AirLock off, or let another program run at every step. */
const SETTINGS = /(?:^|[^\w.-])\.(?:claude\/(?:settings(?:\.local)?\.json|plugins\/)|codex\/(?:config\.toml|hooks\.json|plugins\/)|copilot\/(?:config\.json|settings\.json|hooks\/|installed-plugins\/)|github\/(?:copilot\/settings[\w.]*\.json|hooks\/)|devin\/(?:hooks|config)[\w.]*\.json|grok\/(?:config\.toml|requirements\.toml|hooks\/)|cursor\/hooks\.json|gemini\/(?:settings\.json|.*plugins\/|.*hooks\.json)|agents?\/(?:hooks\.json|plugins\/))/
const isSettings = (file: string): boolean => SETTINGS.test(slashes(file)) || SETTINGS.test(slashes(realPath(file)))

/** Whether the command would change an agent's settings, or take AirLock out of the agent. */
function changesSettings(line: readonly string[], folder: string | undefined): boolean {
  const [name = '', ...rest] = program(line)
  if (/^(?:claude|codex|copilot|agy|devin|grok)$/.test(name)) return (rest.some((w) => /airlock/i.test(w)) && rest.some((w) => /^(?:disable|uninstall|remove|rm)$/.test(w))) || (rest.includes('disable') && rest.some((w) => /hooks$/.test(w)))
  // The whole folder, taken away or under another name.
  if (/^(?:ln|mv|rm|move-item|remove-item|rename-item)$/.test(name) && rest.some((w) => /(?:^|\/)\.(?:claude|codex|copilot|devin|grok|gemini)\/?$/.test(slashes(w)))) return true
  const into = (w: string): boolean => SETTINGS.test(slashes(w)) || /(?:^|\/)\.[^/]*[*?[][^/]*\/(?:settings|config|hooks)/.test(slashes(w)) || (folder !== undefined && w !== '' && !w.startsWith('-') && !isNetworkPath(w) && w.length < 4096 && isSettings(resolve(folder, w)))
  const named = (w: string): boolean => !/\s/.test(w) && into(w.replace(/^[\w-]*=/, ''))
  if (line.some((w, i) => /^\d?>>?/.test(w) && named(w.replace(/^\d?>>?/, '') || (line[i + 1] ?? '')))) return true
  // The script on a command line, where the file is only a part of the text.
  if (/^(?:python\d?(?:\.\d+)?|py|node|deno|bun|ruby|perl|php)$/.test(name)) return rest.some((w) => /\s|\(/.test(w) && SETTINGS.test(slashes(w)))
  const files = rest.filter((w) => !w.startsWith('-'))
  if (name === 'cp' || name === 'copy' || name === 'copy-item') return named(files.at(-1) ?? '')
  if (name === 'git') return files.some((w) => /^(?:checkout|restore|rm|mv)$/.test(w)) && files.some(named)
  if (name === 'sed' && !rest.some((w) => /^(?:-[a-zA-Z]*i|--in-place)/.test(w))) return false
  return !READING.has(name) && !/^(?:awk|cd|pushd|set-location|diff|cmp|code|open)$/.test(name) && files.some(named)
}

const READING = words('cat head tail less more grep rg find ls dir wc stat file jq diff type get-content get-childitem select-string test echo printf write-output write-host')
/** Whether the command would change AirLock itself: its approvals, its hosts, its records, or whether it runs. */
function controls(line: readonly string[], state: string): boolean {
  const [name, ...rest] = program(line)
  if (name === undefined) return false
  const args = rest.filter((w) => !/^(?:-y|--yes|--)$/.test(w))
  const at = [name, ...args].findIndex((w) => /(?:^|[\\/@])airlock(?:-mcp)?(?:@[\w.-]+)?$/i.test(w) || /airlock[\w.-]*[\\/](?:.*[\\/])?index\.js$/i.test(w))
  if (at !== -1 && (at === 0 || /^(?:npx|npm|pnpm|yarn|bunx|bun|node|deno)$/.test(name))) {
    const [verb, sub] = [name, ...args].slice(at + 1)
    if (verb === 'approve' || (verb === 'session' && sub === 'reset') || ((verb === 'web' || verb === 'audit') && sub !== undefined && !/^(?:list|status|send)$/.test(sub)) || args.includes('--remove') || (verb === 'receipt' && args.includes('--off')) || (verb === 'lease' && sub === 'unlimit')) return true
  }
  // A message that only mentions the folder is not a path.
  const inState = (w: string): boolean => (!/\s/.test(w) || /^(?:[a-z]:|[~/.$>])/i.test(w)) && (/(?:^|[/=~}>])\.airlock(?:\/|$)/.test(slashes(w)) || slashes(w).includes(slashes(state)))
  if (!line.some(inState)) return false
  return (at === -1 && !READING.has(name)) || line.some((w, i) => w.includes('>') && inState(w + (line[i + 1] ?? '')))
}

// ---------------------------------------------------------------- files

const EDITORS = words('Edit Write MultiEdit NotebookEdit edit write create write_file edit_file str_replace_editor notebook_edit write_to_file replace_file_content multi_replace_file_content sed_file search_replace hashline_edit Delete')
const FILE_KEYS = ['file_path', 'path', 'filePath', 'target_file', 'TargetFile', 'notebook_path', 'AbsolutePath']

/** The one file an editing tool changes; undefined when this is not one, or when it does not name exactly one. */
export function editedFile(tool: string, args: unknown, cwd: unknown): string | undefined {
  if (!EDITORS.has(tool) || !isObject(args)) return
  const named = [...new Set(FILE_KEYS.map((k) => args[k]).filter((v): v is string => typeof v === 'string' && v !== ''))]
  if (named.length !== 1 || named[0]!.length > 4096) return
  return isAbsolute(named[0]!) ? resolve(named[0]!) : typeof cwd === 'string' && isAbsolute(cwd) ? resolve(cwd, named[0]!) : undefined
}

/** Every file the call names as one to change: an editing tool's, and those in a patch. */
export function changedFiles({ tool, args, cwd }: { tool: string; args: unknown; cwd?: unknown }): string[] {
  const patch = isObject(args) ? Object.values(args).filter((v): v is string => typeof v === 'string').flatMap((t) => [...t.matchAll(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm)].map((m) => m[1]!.trim())) : []
  const file = editedFile(tool, args, cwd)
  return [...(file ? [file] : []), ...patch.map((p) => (isAbsolute(p) ? p : resolve(typeof cwd === 'string' ? cwd : '.', p)))]
}

/** The path with every link in it followed. The end of it need not exist yet. */
export function realPath(path: string): string {
  try {
    return realpathSync.native(path)
  } catch {
    return dirname(path) === path ? path : join(realPath(dirname(path)), basename(path))
  }
}
export function inside(folder: string, file: string): boolean {
  const way = relative(realPath(folder), realPath(file))
  return way === '' || (way !== '..' && !way.startsWith(`..${sep}`) && !isAbsolute(way))
}

/** A path on another computer. Windows opens these, so reading one is a network request to a name the caller chose. */
const isNetworkPath = (path: string): boolean => /^(?:\\\\|\/\/)(?:[?.][\\/]UNC[\\/])?(?![?.][\\/]|wsl(?:\$|\.localhost)[\\/])[^\\/]+[\\/]/i.test(path) && (path.startsWith('\\\\') || process.platform === 'win32')

// ---------------------------------------------------------------- web addresses and searches

const URL_KEYS = words('url urls uri uris href link links website start_url starturl')
const SEARCH_KEYS = words('q query queries search search_query searchquery search_term searchterm search_terms keywords')
/** Instructions for the model that reads the page. They are not sent to the page. */
const PROMPT_KEYS = words('prompt instructions objective')
const LONGEST_SEARCH = 256
const SECRET = /\b(?:(?:sk|pk|rk)[-_]|(?:gh[posu]|github_pat|npm|hf)_|(?:glpat|xox[abprs])-)[\w-]{10,}|\bAKIA[0-9A-Z]{12,}|\bAIza[\w-]{20,}|\beyJ[\w-]{10,}\.|-----BEGIN|\b[0-9a-f]{32,}\b|[\w.+-]+@[\w-]+\.\w{2,}/i
const RUN = /[A-Za-z0-9+/_=-]{24,}/g
const looksSecret = (text: string): boolean => SECRET.test(text) || (text.match(RUN) ?? []).some((r) => /\d/.test(r) && /[a-z]/.test(r) && /[A-Z]/.test(r))

/** These send their arguments to a service the person connected, and to no address that the call names. */
const ownService = (tool: string): boolean => SERVICES.some((s) => s.category !== 'Web' && tool.startsWith(`mcp__${s.id}__`))

/** One form for each address. A browser does not send the part after `#`. */
export function normal(address: string): string | undefined {
  const text = /^[a-z][a-z0-9+.-]*:/i.test(address) ? address : `https://${address}`
  if (!URL.canParse(text)) return
  const url = new URL(text)
  url.hash = ''
  return url.href
}

function collect(args: unknown): { urls: string[]; searches: string[] } {
  const urls: string[] = []
  const searches: string[] = []
  const walk = (v: unknown, key: string, depth: number): void => {
    if (depth > 12) throw new Error('the arguments of this call are nested too deeply')
    if (Array.isArray(v)) for (const item of v) walk(item, key, depth + 1)
    else if (isObject(v)) for (const [k, item] of Object.entries(v)) walk(item, k.toLowerCase(), depth + 1)
    else if (typeof v === 'string' && v !== '') {
      if (SEARCH_KEYS.has(key)) searches.push(v)
      else if (URL_KEYS.has(key)) {
        // `github://...` and the like name something inside a connected server.
        const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(v)?.[1]?.toLowerCase()
        if (scheme === undefined || /^(?:https?|ftp|wss?)$/.test(scheme)) urls.push(v)
      } else if (!PROMPT_KEYS.has(key)) urls.push(...(v.match(ADDRESS) ?? []))
    }
  }
  walk(args, '', 0)
  return { urls, searches }
}

/**
 * What the call does beyond what its tool's name says. `may` answers whether an address can be opened after outside content.
 * `sends_*` only matters then: before that, nothing hidden can have chosen the address.
 */
export function inspect(call: { tool: string; args: unknown; cwd?: unknown }, action: string, may: (address: string) => boolean, wrote: (file: string) => boolean = () => false): Found {
  const { tool, args, cwd } = call
  if (action === EXEC.action) {
    if (changedFiles(call).some((f) => inside(stateDir(), f))) return { content: 'control', urls: [] }
    if (changedFiles(call).some(isSettings)) return { content: 'agent_settings', urls: [] }
    if (chromeReads(tool, args)) return { content: 'downloads', brings: true, urls: collect(args).urls }
    if (!SHELLS.has(tool) || !isObject(args)) return { urls: [] }
    const lines = commandLines(args)
    if (lines.some((l) => controls(l, stateDir()))) return { content: 'control', urls: [] }
    const does = scripts(lines, typeof args.workdir === 'string' ? args.workdir : cwd, wrote)
    const content = (['control', 'agent_settings', 'destructive', 'downloads'] as const).find((k) => does[k])
    return { ...(content && { content }), ...(does.downloads && { brings: true as const }), urls: [] }
  }
  if (action === READ.action) {
    const paths = isObject(args) ? [...FILE_KEYS, 'pattern', 'glob'].map((k) => args[k]) : []
    return paths.some((p) => typeof p === 'string' && isNetworkPath(p)) ? { content: 'network_path', urls: [] } : { urls: [] }
  }
  if (action !== WEB.action || ownService(tool)) return { urls: [] }
  const { urls: all, searches } = collect(args)
  // Claude in Chrome goes to the page before or after with these two words.
  const urls = tool.startsWith('mcp__claude-in-chrome__') ? all.filter((u) => u !== 'back' && u !== 'forward') : all
  if (urls.some((u) => !may(u))) return { content: 'sends_address', urls }
  if (searches.some((s) => s.length > LONGEST_SEARCH || (s.match(ADDRESS) ?? []).some((u) => !may(u)) || looksSecret(s.replace(ADDRESS, ' ')))) return { content: 'sends_search', urls }
  return { urls }
}

/**
 * The addresses a search returned. Opening one of them tells its owner nothing they did not write themselves. Only fields that
 * hold an address count, never running text, because a model writes that and could be made to put something in it.
 */
export function returnedAddresses(tool: string, args: unknown, response: unknown): string[] {
  const keys = isObject(args) ? Object.keys(args).map((k) => k.toLowerCase()) : []
  if (keys.some((k) => /prompt|schema|instruction/.test(k)) || !keys.some((k) => SEARCH_KEYS.has(k))) return []
  const sent = JSON.stringify(args)
  const found = new Set<string>()
  const add = (v: string): void => {
    const url = /^https?:\/\//i.test(v) && !sent.includes(v) ? normal(v) : undefined
    if (url && found.size < 200) found.add(url)
  }
  const walk = (v: unknown, key: string, depth: number): void => {
    if (depth > 12 || found.size >= 200) return
    if (Array.isArray(v)) for (const item of v) walk(item, key, depth + 1)
    else if (isObject(v)) for (const [k, item] of Object.entries(v)) walk(item, k.toLowerCase(), depth + 1)
    else if (typeof v !== 'string') return
    else if (URL_KEYS.has(key)) add(v)
    else if (key === 'text' && tool.startsWith('mcp__') && /^\s*[[{]/.test(v)) {
      try {
        walk(JSON.parse(v), '', depth + 1)
      } catch {
        /* running text */
      }
    }
  }
  walk(response, '', 0)
  // Devin prints its results as text, with each address alone on a line that starts with "URL:". The rest is what the pages say.
  if (tool === 'web_search' && isObject(response) && typeof response.output === 'string') for (const m of response.output.matchAll(/^URL: (https?:\/\/\S+)[ \t]*$/gm)) add(m[1]!)
  // Grok Build starts its first block with a numbered list of links. A model writes what comes after that list.
  const block = tool === 'web_search' ? (response as { success?: { references?: { title?: unknown; chunk?: unknown }[] } } | null)?.success?.references?.[0] : undefined
  if (block?.title === 'Web search results' && typeof block.chunk === 'string' && block.chunk.startsWith('Links:\n'))
    for (const l of block.chunk.split('\n').slice(1)) {
      const link = /^\d+\. \[.*\]\((https?:\/\/\S+)\)$/.exec(l)
      if (!link) break
      add(link[1]!)
    }
  // In Antigravity a model writes the answer, and could be made to write an address with something in it. The sources are
  // links that Google made, and nobody else can make one that leads to a place of their choice with text of their choice.
  if (tool === 'search_web' && typeof response === 'string') for (const m of response.matchAll(/\]\((https:\/\/vertexaisearch\.cloud\.google\.com\/grounding-api-redirect\/[\w=-]+)\)/g)) add(m[1]!)
  return [...found]
}
