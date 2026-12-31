// SPDX-License-Identifier: Apache-2.0
// Looks at what is in a call, not only at the tool's name. Like toolmap.ts this only classifies: what it finds leads to
// another action of policies/airlock.rego, and that policy decides. It reads the call, and a script the call runs, as text. So a
// program that builds an address or a command while it runs is not noticed.
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { SERVICES, toolPrefixes } from '../../../src/lib/services'
import type { ReceiptContext } from '../../../src/lib/ledger'
import { destructive, emptiesData, holdsData, losesData, movesData } from './destructive'
import { imported, listsHidden, patchedFiles, patches, testFiles } from './loads'
import { clonedFrom, docOfPackage } from './localfile'
import { packed, SEALED } from './packed'
import { isTemporary, pieced } from './pieces'
import { stateDir } from './state'
import { chromeReads, chromeUrls, EXEC, READ, TERMINAL, WEB } from './toolmap'

/** The policy refuses this one for a session that has read outside content. */
export const EGRESS = 'mcp.network.post_webhook'
/** No rule names this one, so the policy refuses it. */
export const CONTROL = 'airlock.control.change'

export interface Found {
  readonly content?: ReceiptContext['content']
  /** The command brings in outside content, whatever else it does. */
  readonly brings?: true
  /** It may write a program that downloads. From now on every file that changes counts as written by the session. */
  readonly mentions?: true
  /** Repositories it downloads. What is in them was written by someone else. */
  readonly clones?: readonly Clone[]
  /** It reads a file that came from outside: from one of those repositories, or the text that comes with a package. */
  readonly reads?: readonly string[]
  /** Every web address the call would open. */
  readonly urls: readonly string[]
}

/** A repository that a session downloaded, and the site it came from. */
export interface Clone {
  readonly folder: string
  readonly site: string
}
/** The name of this source where a person can trust it. */
export const PACKAGES = 'installed packages'

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const words = (text: string): Set<string> => new Set(text.split(' '))

// ---------------------------------------------------------------- shell commands

export const SHELLS = words('Bash PowerShell exec bash powershell shell run_command run_program run_terminal_command write_to_process write_powershell write_bash send_command_input Monitor mcp__terminal__run_in_terminal')
const COMMAND_KEYS = ['command', 'cmd', 'CommandLine', 'script', 'input', 'chars']

const RUNNER = /^(?:python\d?(?:\.\d+)?|py|node|deno|bun|ruby|perl|php)$/
/** Options that say nothing about which program runs. */
const PLAIN_OPTION = /^-(?:[IBEsuSq]+|-(?:no-warnings|input-type=\w+))$/
/** The program that reads its script from what is typed or sent to it: `python -`, `node`. Undefined when it names a file or holds its script. */
function readsScript(line: readonly string[]): string | undefined {
  const [name = '', ...rest] = program(line)
  if (!RUNNER.test(name)) return
  const left = rest.filter((w, i) => !(i === 0 && w === 'run' && /^(?:deno|bun)$/.test(name)) && !PLAIN_OPTION.test(w) && !/^-[XW]/.test(w) && !/^-[XW]$/.test(rest[i - 1] ?? '') && !/^\d?>/.test(w))
  return left.length === 0 || left[0] === '-' || left[0] === '/dev/stdin' ? name : undefined
}
const TEXTS = /"""(?:\\[\s\S]|[^\\])*?"""|'''(?:\\[\s\S]|[^\\])*?'''|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`/.source
/** What a program starts as a command, or runs as code, stays, however long it is. */
const STARTS = /\b(?:system|popen|exec|execSync|execFile|execFileSync|eval|spawn|spawnSync|run|call|check_call|check_output|Function)\s*\(\s*\[?\s*[rbf]?$/i
/** A whole program often edits documents or tests, and what a comment or a longer text in it says about these files is not a path. */
function withoutProse(name: string, text: string): string {
  const notes = /^(?:py|ruby|perl)/.test(name) ? '#[^\\n]*' : '//[^\\n]*|/\\*[\\s\\S]*?\\*/'
  return text.replace(new RegExp(`${TEXTS}|${notes}`, 'g'), (all, at: number) => {
    if (!/^["'`]/.test(all)) return ' '
    const said = all.replace(/^("""|'''|["'`])([\s\S]*)\1$/, '$2')
    const path = !/\s/.test(said) || (!said.includes('\n') && /^(?:[a-z]:|[~/.$])/i.test(said))
    return path || STARTS.test(text.slice(Math.max(0, at - 60), at)) || !(names(said) || SETTINGS.test(slashes(said))) ? all : '""'
  })
}
const withScript = (name: string, text: string): string[] => [name, /^py/.test(name) ? '-c' : '-e', withoutProse(name, text)]
/** The commands that a program starts and spells out: `os.system('...')`, `spawnSync('rm', ['-rf', 'x'])`, `subprocess.run(['rm', 'x'])`. */
function starts(text: string): string[] {
  const CALL = String.raw`\b(?:system|popen|Popen|exec|execSync|execFile|execFileSync|spawn|spawnSync|run|call|check_call|check_output|getoutput)\s*\(\s*`
  const found = [...text.matchAll(new RegExp(String.raw`${CALL}[rbf]?(["'${'`'}])((?:\\.|(?!\1).)+?)\1(?:\s*,\s*\[([^\]]*)\])?`, 'g'))].map((m) => [m[2]!.replace(/\\(["'])/g, '$1'), m[3]] as const)
  const lists = [...text.matchAll(new RegExp(String.raw`${CALL}\[([^\]]*)\]`, 'g'))].map((m) => ['', m[1]] as const)
  return [...found, ...lists].map(([first, list]) => [first, ...[...(list ?? '').matchAll(/(["'`])((?:\\.|(?!\1).)*?)\1/g)].map((m) => `'${m[2]!.replace(/'/g, '"')}'`)].filter(Boolean).join(' '))
}
/** `$(echo rm) x` is `rm x`. */
const spoken = (text: string): string =>
  text.replace(/(=)?(?:\$\(\s*(?:echo|printf)\s+(?:-n\s+)?(["']?)([\w\s./:@=+,~-]*)\2\s*\)|`\s*(?:echo|printf)\s+(?:-n\s+)?(["']?)([\w\s./:@=+,~-]*)\4\s*`)/g, (_all, set: string | undefined, _q, a?: string, _r?: string, b?: string) => (set ? `="${a ?? b ?? ''}"` : (a ?? b ?? '')))

/** What a here-document gives to a command that does not run it, such as `cat > x.mjs <<E`. */
const fed = new WeakMap<readonly string[], string>()

/** Settings of Git whose value is a command. */
const GIT_RUNS = /^(?:core\.(?:pager|editor|sshcommand|fsmonitor|askpass|gitproxy|alternaterefscommand)|sequence\.editor|credential\.(?:.*\.)?helper|diff\.external|(?:diff|difftool|mergetool|merge|filter|trailer|man|browser)\..*\.(?:command|cmd|textconv|driver|clean|smudge|process)|pager\..*|gpg\.(?:.*\.)?program)$/i
const GIT_VARIABLE = /^GIT_(?:PAGER|EDITOR|SEQUENCE_EDITOR|SSH_COMMAND|EXTERNAL_DIFF|ASKPASS|PROXY_COMMAND)=/
const inQuotes = (all: readonly string[]): string => all.map((w) => `'${w.replace(/'/g, '"')}'`).join(' ')
/** The commands that a Git command spells out in its settings: `git -c alias.z='!rm x' z`, `git -c core.pager='rm x' log`, `git config alias.z '!rm x'`. */
function gitRuns(line: readonly string[]): string[] {
  const rest = program(line).slice(1)
  const before = line.slice(0, line.length - rest.length - 1).filter((w) => /^[A-Za-z_]\w*=/.test(w))
  const variable = (name: string): string => before.find((w) => w.startsWith(`${name}=`))?.slice(name.length + 1) ?? ''
  const set: [string, string][] = before.flatMap((w): [string, string][] => {
    const n = /^GIT_CONFIG_KEY_(\d+)=(.*)$/s.exec(w)
    return n ? [[n[2]!, variable(`GIT_CONFIG_VALUE_${n[1]}`)]] : []
  })
  const setting = (text: string): [string, string] => [text.split('=', 1)[0]!, text.includes('=') ? text.slice(text.indexOf('=') + 1) : '']
  let at = 0
  for (; at < rest.length && rest[at]!.startsWith('-'); at++) {
    const w = rest[at]!
    if (w === '-c') set.push(setting(rest[++at] ?? ''))
    else if (/^--config-env(?:=|$)/.test(w)) {
      const [key, name] = setting(w.includes('=') ? w.slice(w.indexOf('=') + 1) : (rest[++at] ?? ''))
      set.push([key, variable(name)])
    } else if (/^(?:-C|--git-dir|--work-tree|--namespace|--super-prefix|--attr-source)$/.test(w)) at++
  }
  let [name = '', ...args] = rest.slice(at)
  if (name === 'config') {
    const key = args.findIndex((w) => /^alias\../i.test(w) || GIT_RUNS.test(w))
    if (key !== -1 && args[key + 1] !== undefined) set.push([args[key]!, args[key + 1]!])
  }
  const found = before.filter((w) => GIT_VARIABLE.test(w)).map((w) => w.slice(w.indexOf('=') + 1))
  const aliases = new Map<string, string>()
  for (const [key, value] of set) {
    const alias = /^alias\.(.+?)(?:\.command)?$/is.exec(key)?.[1]
    if (alias !== undefined) {
      aliases.set(alias.toLowerCase(), value.trim())
      found.push(value.trim().startsWith('!') ? value.trim().slice(1) : `git ${value}`)
    } else if (GIT_RUNS.test(key)) found.push(value.trim().replace(/^!/, ''))
  }
  // What follows the name of an alias goes to its command, and an alias can name another one.
  for (let value = aliases.get(name.toLowerCase()); value !== undefined; value = aliases.get(name.toLowerCase())) {
    aliases.delete(name.toLowerCase())
    if (value.startsWith('!')) {
      found.push(`${value.slice(1)} ${inQuotes(args)}`)
      break
    }
    const [first = '', ...more] = commands(value)[0] ?? []
    ;[name, args] = [first, [...more, ...args]]
    found.push(`git ${inQuotes([name, ...args])}`)
  }
  return found
}

/** Splits a command line into simple commands of words. Quotes are respected, and `$(...)` and backticks inside them are read too. */
export function commands(text: string, depth = 0): string[][] {
  if (depth > 4) return []
  // The body of a here-document is data, unless a shell reads it. A script that another program reads is judged like one after `-c`.
  const bodies: string[] = []
  const source = spoken(text).replace(/^(.*)<<-?[ \t]*(['"]?)(\w+)\2([^\n]*)\n([\s\S]*?)\n?[ \t]*^[ \t]*\3(?=\s|$)/gm, (all, before: string, _q, _name, after: string, body: string) => {
    if (/(?:^|[\s|;&/(])(?:(?:ba|z|da|k)?sh|pwsh|powershell)(?=\s|$)/i.test(before)) return all
    return `${before} \u0001${bodies.push(body) - 1}\u0001 ${after}`
  })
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
  for (const [i, l] of found.entries()) {
    const at = l.findIndex((w) => /^\u0001\d+\u0001$/.test(w))
    const body = at === -1 ? undefined : bodies[Number(l[at]!.slice(1, -1))]
    if (at !== -1) l.splice(at, 1)
    const here = l.findIndex((w) => w.startsWith('<<<'))
    const typed = body ?? (here === -1 ? undefined : l[here]!.slice(3) || l[here + 1])
    const name = readsScript(here === -1 ? l : l.slice(0, here))
    if (typed === undefined) continue
    fed.set(l, typed)
    if (name) found[i] = withScript(name, typed)
    // `cat <<E | python -`
    else if (/^(?:cat|tee)$/.test(program(l)[0] ?? '') && !l.some((w) => /^\d?>/.test(w)) && found[i + 1] && readsScript(found[i + 1]!)) found[i + 1] = withScript(readsScript(found[i + 1]!)!, typed)
  }
  // `echo "..." | python -`, and in PowerShell a text of its own: `@'...'@ | python -`
  for (const [i, l] of found.entries()) {
    const [name, before] = [readsScript(l), found[i - 1]]
    if (!name || !before) continue
    if (/^(?:echo|printf|write-output)$/.test(program(before)[0] ?? '')) found[i] = withScript(name, program(before).slice(1).join(' '))
    else if (before.length === 1 && /\s|\(/.test(before[0]!)) found[i] = withScript(name, before[0]!.replace(/^@|@$/g, ''))
  }
  for (const { runs, text: said } of packed(source)) {
    if (runs === SEALED) found.push([SEALED])
    else if (RUNNER.test(runs)) found.push(withScript(runs, said))
    else inner.push(said)
  }
  for (const l of found) if (RUNNER.test(program(l)[0] ?? '')) for (const [i, w] of l.entries()) if (/\s|\(/.test(w)) l[i] = pieced(w)
  for (const l of [...found]) {
    // `bash -c "..."`, `powershell -Command "..."` and `eval "..."` carry another command line.
    const at = l.findIndex((w) => /^(?:-\w*c|-command|\/c)$/i.test(w))
    const name = program(l)[0] ?? ''
    if (/^(?:ba|z|da|k)?sh$|^pwsh$|^powershell$|^cmd$/.test(name) && at > 0) inner.push(l.slice(at + 1).join(' '))
    else if (/^pwsh$|^powershell$/.test(name)) inner.push(program(l).slice(1).filter((w) => !w.startsWith('-')).join(' '))
    if (name === 'eval') inner.push(program(l).slice(1).join(' '))
    // It runs when the shell is done, or at a signal.
    if (name === 'trap') inner.push(program(l).slice(1).find((w) => !w.startsWith('-')) ?? '')
    if (name === 'git') inner.push(...gitRuns(l))
    // `find ... -exec <command> ;`, and a command that a program on the command line starts.
    if (name === 'find') for (const [i, w] of l.entries()) if (/^-(?:exec|execdir|ok|okdir)$/.test(w)) inner.push(l.slice(i + 1).map((a) => `'${a.replace(/'/g, '"')}'`).join(' '))
    if (/^(?:python\d?(?:\.\d+)?|py|node|deno|bun|ruby|perl|php|g?awk)$/.test(name)) inner.push(...l.flatMap(starts))
  }
  found.push(...passedOn(source, found))
  return [...found, ...inner.flatMap((t) => commands(t, depth + 1))]
}
/** `f() { "$@"; }; f rm x` runs `rm x`: what a function, or `set --`, makes of the words it is given when one of them is the program. */
function passedOn(source: string, lines: readonly string[][]): string[][] {
  const bodies = lines.filter((l) => /^\$(?:[@*\d]|\{[@*\d])/.test(program(l)[0] ?? ''))
  if (!bodies.length) return []
  const names = new Set([...source.matchAll(/(?:^|[\s;&|])([A-Za-z_][\w-]*)\s*\(\s*\)|\bfunction\s+([A-Za-z_][\w-]*)/g)].map((m) => (m[1] ?? m[2]!).toLowerCase()))
  const given = lines.flatMap((l) => (l[0] === 'set' && l[1] === '--' ? [l.slice(2)] : names.has(program(l)[0] ?? '') ? [program(l).slice(1)] : [])).filter((g) => g.length)
  return given.slice(0, 64).flatMap((g) => bodies.map((b) => b.flatMap((w) => (/^\$(?:[@*]|\{[@*][^}]*\})$/.test(w) ? g : [w.replace(/\$(?:([1-9])|\{([1-9])\})/g, (_all, x?: string, y?: string) => g[Number(x ?? y) - 1] ?? '')])).filter(Boolean)))
}

/** The simple commands in the arguments of a shell tool. */
export function commandLines(args: unknown): string[][] {
  return isObject(args) ? aliased(linesOf(args)) : []
}
/** With what `alias g=curl` stands for in place of `g`. */
function aliased(lines: string[][]): string[][] {
  const names = new Map<string, string[]>()
  return lines.map((l) => {
    if (l[0] === 'alias') {
      for (const w of l.slice(1)) {
        const m = /^([\w.-]+)=(.+)$/s.exec(w)
        if (m) names.set(m[1]!, commands(m[2]!)[0] ?? [])
      }
      return l
    }
    const at = l.findIndex((w) => !/^(?:[A-Za-z_]\w*=.*|then|do|else|if|while|until|!)$/s.test(w)), to = names.get(l[at] ?? '')
    return to?.length ? [...l.slice(0, at), ...to, ...l.slice(at + 1)] : l
  })
}
function linesOf(args: Record<string, unknown>): string[][] {
  return COMMAND_KEYS.flatMap((k) => {
    const v = args[k]
    return typeof v === 'string' ? commands(v) : Array.isArray(v) && v.every((w) => typeof w === 'string') ? commands((v as string[]).map((w) => `'${w.replace(/'/g, '"')}'`).join(' ')) : []
  })
}

/** The options of these programs that have a value of their own. */
const VALUED = new Map<string, RegExp>([
  ['xargs', /^(?:-[dIaEnPLs]|--(?:delimiter|arg-file|max-args|max-procs|max-lines|max-chars))$/],
  ['sudo', /^(?:-[ugpCrtTDRh]|--(?:user|group|prompt|chdir))$/],
  ['env', /^(?:-[uC]|--(?:unset|chdir))$/],
  ['exec', /^-a$/],
])
/** The words from the program's name on, without its folder, `.exe`, variables set before it, and programs that only start another. */
export function program(line: readonly string[]): string[] {
  let at = 0
  let valued: RegExp | undefined
  for (; at < line.length; at++) {
    const w = line[at]!.replace(/^\/(?:usr\/(?:local\/)?)?bin\/(?=(?:env|nice|nohup|sudo|time|timeout|xargs)$)/, '')
    // The value of an option before it: `xargs -d '\n' curl`.
    if (valued?.test(line[at - 1] ?? '')) continue
    valued = VALUED.get(w) ?? valued
    if (!/^[A-Za-z_]\w*=/.test(w) && !/^(?:sudo|doas|time|nohup|coproc|env|command|exec|xargs|timeout|nice|ionice|stdbuf|setsid|then|do|else|if|while|!|-\S*|\d+(?:\.\d+)?[smhd]?)$/.test(w)) break
  }
  const [first, ...rest] = line.slice(at)
  return first === undefined ? [] : [basename(first.replace(/\\/g, '/')).replace(/\.(?:exe|cmd)$/i, '').toLowerCase(), ...rest]
}

const DOWNLOADERS = words('curl wget http https xh lynx w3m links aria2c iwr irm invoke-webrequest invoke-restmethod start-bitstransfer')
const ADDRESS = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>`\\)\]}]+/gi
const LOOPBACK = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)$/i
export const isLocal = (address: string): boolean => {
  // A file of this computer. With a name after the two slashes it is another computer's.
  if (/^file:\/\/(?:\/(?!\/)|$)/i.test(address)) return true
  const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(address) ? address : `http://${address}`
  return URL.canParse(url) && LOOPBACK.test(new URL(url).hostname)
}

/** `curl -s -o /dev/null -w "%{http_code}" ...` prints numbers that curl made itself, and nothing that the site wrote. */
function onlyStatus(rest: readonly string[]): boolean {
  let [gone, format] = [0, true]
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]!
    const value = /^(?:-[sSfLkg]*([owmAH])|--(output|write-out|max-time|connect-timeout|user-agent|header|retry))$/.exec(w)
    if (value) {
      const [kind, v = ''] = [value[1] ?? value[2], rest[++i]]
      if (kind === 'o' || kind === 'output') gone += /^(?:\/dev\/null|nul)$/i.test(v) ? 1 : NaN
      if (kind === 'w' || kind === 'write-out') format &&= !v.startsWith('@') && [...v.matchAll(/%\{?(\w*)/g)].every((m) => /^(?:http_code|response_code|http_version|size_\w+|speed_\w+|time_\w+|num_\w+|ssl_verify_result|exitcode)$/.test(m[1]!))
    } else if (!/^(?:https?:\/\/\S+|-[sSfLkgI]+|--(?:silent|show-error|fail|location|head|insecure|globoff)|2>|2>&1|\/dev\/null)$/i.test(w) && !/^"?\$/.test(w)) return false
  }
  // Each address needs an output of its own; what a variable holds cannot be counted.
  return format && gone >= Math.max(1, rest.filter((w) => /^https?:/i.test(w)).length)
}

/** The words that are no option and no redirection. The value of an option counts as one, so an option that is not known here only makes it stricter. */
const plainWords = (rest: readonly string[]): string[] => rest.filter((w, i) => !w.startsWith('-') && !/^(?:\d|&)?>/.test(w) && !/^(?:\d|&)?>>?$/.test(rest[i - 1] ?? ''))
/** What a registry works out itself, or limits to a version: no room for a sentence. */
const NPM_FACTS = /^(?:name|_id|version|versions|time(?:\..+)?|dist-tags(?:\..+)?|dist(?:\.(?:shasum|integrity|tarball|unpackedSize|fileCount))?)$/
/** `npm view` and its like show the description and the README, and a search shows those of anyone. */
function showsPackage(name: string, rest: readonly string[]): boolean {
  if (name === 'cargo' || name === 'gem' || name === 'docker') return /^(?:search|info)$/.test(rest[0] ?? '') && !(name === 'docker' && rest[0] === 'info')
  if (!/^(?:npm|pnpm|yarn|bun)$/.test(name)) return false
  const at = rest.findIndex((w) => !w.startsWith('-') && !/^(?:pm|npm)$/.test(w))
  // `npm --prefix app view x`: the word after an option may be its value.
  const verb = [at, at + 1].find((i) => i >= 0 && /^(?:view|info|show|v|search|find|s|se)$/.test(rest[i] ?? '') && (i === at || rest[at - 1]?.startsWith('-')))
  if (verb === undefined) return false
  if (/^(?:search|find|s|se)$/.test(rest[verb]!)) return true
  const [, ...fields] = plainWords(rest.slice(verb + 1))
  return !fields.length || !fields.every((f) => NPM_FACTS.test(f))
}
/** Fields of `gh ... --json` that nobody can write a sentence in. A title, a branch name and the name of a check are not here. */
const GH_FACTS = words('additions attempt changedFiles closed closedAt conclusion createdAt databaseId defaultBranchRef deletions event headRefOid headSha id isArchived isDraft isEmpty isFork isPrivate mergeable mergeStateStatus mergedAt name nameWithOwner number owner publishedAt pushedAt startedAt state stateReason status tagName updatedAt url viewerPermission visibility workflowDatabaseId')
function ghFacts(rest: readonly string[]): boolean {
  const i = rest.findIndex((w) => /^--json(?:=|$)/.test(w))
  const fields = i === -1 ? undefined : (rest[i]!.split('=')[1] ?? rest[i + 1])
  return Boolean(fields) && !rest.some((w) => /^--(?:log|comments)/.test(w)) && rest.filter((w) => w.startsWith('--json')).length === 1 && fields!.split(',').every((f) => GH_FACTS.has(f))
}
/** Whether the command brings text from the internet to the agent. */
function downloads(line: readonly string[], folder?: string): boolean {
  const [name, ...rest] = program(line)
  if (name === undefined) return false
  if (DOWNLOADERS.has(name)) {
    if (name === 'curl' && onlyStatus(rest)) return false
    const urls = rest.flatMap((w) => w.match(ADDRESS) ?? [])
    const targets = urls.length ? urls : rest.filter((w) => /^(?:[\w-]+\.)+[a-z]{2,}(?:[:/]|$)|^(?:localhost|127\.|\[::1\])/i.test(w))
    // Only options, such as --version, open nothing. An address in a variable counts, because it cannot be read here.
    // `... | xargs curl` gets its addresses from the command before it.
    // A file can name the address: `curl -K file`, `wget -i file`, and without any address curl's own file does.
    if (rest.some((w) => (name === 'curl' ? /^(?:-[a-zA-Z]*K.*|--config(?:=.*)?)$/ : name === 'wget' ? /^(?:-[a-zA-Z]*i|--input-file(?:=.*)?)$/ : /^\b$/).test(w))) return true
    if (name === 'curl' && !targets.length && rest.some((w) => /^-[sSfLkg]+$/.test(w))) return true
    return targets.length ? !targets.every(isLocal) : rest.some((w) => w.includes('$')) || /(?:^|[\\/])(?:xargs|parallel)$/.test(line[0] ?? '')
  }
  if (name === 'gh' || name === 'glab') return rest[0] === 'api' || (rest[0] === 'search' || (/^(?:issue|pr|mr|release|gist|discussion|repo|run|workflow|ci)$/.test(rest[0] ?? '') && /^(?:view|list|ls|diff|status|note|checks|watch|trace)$/.test(rest[1] ?? ''))) && !(name === 'gh' && ghFacts(rest))
  if (showsPackage(name, rest)) return true
  if (name === 'git' && listsRemote(rest, folder)) return true
  if (/^(?:nc|ncat|telnet)$/.test(name)) return !rest.some((w) => /^-\w*[lz]/.test(w)) && rest.some((w) => /^(?:[\w-]+\.)+[a-z\d]+$/i.test(w) && !isLocal(w))
  // Bash opens a connection by itself for this name.
  if (rest.some((w) => /\/dev\/(?:tcp|udp)\/(?!localhost\/|127\.)/.test(w))) return true
  // A script on the command line that names an address and a way to open it, or opens one that it puts together.
  const script = rest.join(' ')
  if (RUNNER.test(name) && (talksBack(script) || opensHost(script) || opensLibrary(script))) return true
  return RUNNER.test(name) && (canOpen(name, script) || SOCKETS.test(script)) && (opensAddress(script) || (CONNECTS.test(script) && !/localhost|127\.0\.0\.1|::1/.test(script)))
}
/** `git ls-remote` shows every name that the owner of the repository chose. One tag or branch that the command names itself is no news. */
function listsRemote(rest: readonly string[], folder: string | undefined): boolean {
  const at = rest.indexOf('ls-remote')
  if (at === -1) return false
  const [from = '', ...refs] = plainWords(rest.slice(at + 1))
  return (!refs.length || !refs.every((r) => /^(?:HEAD|refs\/[\w./-]+|v?\d[\w.-]*)$/.test(r))) && clonedFrom(from, folder ?? '/') !== undefined
}
/** A library for the network, beside the address of another computer. A server of the project itself names such addresses too. */
const LIBRARY = /\brequire\s*\(\s*["'`](?:node:)?(?:https?|http2|undici|axios|node-fetch|got|superagent)["'`]|\bfrom\s*["'`](?:node:)?(?:https?|http2|undici|axios|node-fetch|got|superagent)["'`]|\b(?:import|from)\s+(?:urllib\d?(?:\.request\b|\s+import\s+(?:[\w,\s]*\b)?request\b)|http\.client|xmlrpc\.client|requests|httpx|aiohttp|websockets?|ftplib|pycurl)\b/
const opensLibrary = (text: string): boolean => LIBRARY.test(text) && !/\bcreateServer\b|\bhttp\.server\b/.test(text) && (text.match(ADDRESS) ?? []).some((u) => !isLocal(u))
/** A client that is given the name of a computer and not an address: `http.client.HTTPConnection('host')`, `http.get({ host })`. */
const HOSTED = /\b(?:HTTPS?Connection|open_connection|POP3(?:_SSL)?|IMAP4(?:_SSL)?|NNTP|Telnet|FTP(?:_TLS)?)\s*\(\s*([^,)]*)|\bhttps?(?:["'`]\s*\))?\s*\.\s*(?:get|request)\s*\(\s*\{([^}]*)/g
const opensHost = (text: string): boolean =>
  [...text.matchAll(HOSTED)].some(([, first, options]) => {
    const host = first ?? /\bhost(?:name)?\s*:\s*([^,}]*)/.exec(options ?? '')?.[1]
    // Without one it is this computer.
    if (host === undefined) return false
    const named = /^\s*[rbf]?(["'`])([^"'`${]*)\1/.exec(host)?.[2]
    return named === undefined ? !/localhost|127\.0\.0\.1|::1/.test(text) : !isLocal(named)
  })
const opensAddress = (text: string): boolean => OPENS.test(text) && (text.match(ADDRESS) ?? []).some((u) => !isLocal(u))
/** `python -c "..."` that names a way to download which only another language has. It may write that to a file. */
const onlyNames = (line: readonly string[]): boolean => {
  const [name = '', ...rest] = program(line)
  return RUNNER.test(name) && rest.some((w) => /^(?:-[cep]|--eval|--print)$/.test(w)) && opensAddress(rest.join(' ')) && !canOpen(name, rest.join(' '))
}
const SOCKETS = /\bcreate_connection\b|\.connect\b|\b(?:net|tls)\.createConnection\b/
/** The library `requests` counts when a name follows or it is imported. "Pull requests." at the end of a sentence is only text. */
const OPENS = /\brequests\.(?=\w)|\b(?:import|from)\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*(?:requests|httpx)\b|\b(?:urlopen|urlretrieve|httpx\.|fetch\(|axios|https?\.get|Net::HTTP|LWP|HTTP::Tiny|file_get_contents)|\[\s*["'`]fetch["'`]\s*\]/
/** A connection opened by hand, or an address that is put together in the call that opens it. */
const CONNECTS = /\bIO::Socket::\w+\s*->\s*new\b|\bcreate_connection\s*\(|\.connect\s*\(\s*\(|\b(?:net|tls)(?:["'`]\s*\))?\s*\.\s*(?:connect|createConnection)\s*\(|\bnew\s+(?:[\w$]+\.)?Socket\s*\(|\bTCPSocket\b|\bfsockopen\s*\(|\b(?:urlopen|urlretrieve|fetch|(?:requests|httpx|axios)\.(?:get|post|request))\s*\(\s*(?:f?["'`][^"'`]*["'`]\s*\+|[^"'`)]*\+)/
/** A program that opens a connection by hand and reads what comes back. Nobody can tell what is at the other end, also on this computer. */
const talksBack = (text: string): boolean => /\bsocket\b|\bnet\b|\btls\b|TCPSocket|fsockopen|IO::Socket/.test(text) && (CONNECTS.test(text) || /\bsocket\s*\(/.test(text)) && !/\.(?:listen|bind)\s*\(/.test(text) && /\.recv(?:_into|from)?\s*\(|\.makefile\s*\(|\.on\s*\(\s*["'`]data|\.pipe\s*\(|\bfgets\b|\bfread\b|\.(?:read|gets|readpartial)\b|<\$/.test(text)
const PRINTS = /\bconsole\.(?:log|info|dir)\b|\bprocess\.stdout\b|\bprint\s*\(|\bsys\.stdout\b|\b(?:puts|echo)\b/
/** A program that opens an address which is written out in the call itself. */
const FETCHES = /\b(?:fetch|axios(?:\.(?:get|request))?|urlopen|urlretrieve|(?:requests|httpx)\.get|https?\.get|file_get_contents)\s*\(\s*f?["'`]((?:https?|ftp):\/\/[^"'`\s]+)/g

/** Whether this place in a program is inside a string or a comment, such as the sample code of a scanner. Judged by its own line. */
const quoted = (text: string, at: number): boolean => {
  const before = text.slice(text.lastIndexOf('\n', at - 1) + 1, at)
  if (/^\s*(?:#|\*|\/\*)|(?:^|[^:])\/\//.test(before)) return true
  const open = before.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '')
  return /["'`]/.test(open) && !/`[^`]*\$\{[^}]*$/.test(open)
}

const CLIENT = /\brequests\.(?=\w)|\b(?:import|from)\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*(?:requests|httpx)\b|\b(?:urlopen|urlretrieve|httpx\.|aiohttp|fetch\(|axios|https?\.(?:get|request)|Net::HTTP|LWP|file_get_contents|curl|wget|HTTPS?Connection|Invoke-(?:WebRequest|RestMethod))|\[\s*["'`]fetch["'`]\s*\]/i
/** What opens an address in one language, and what starts another program there or runs text as code. Other words from the list above are only text in it. */
const PYTHON = /\b(?:import|from)\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*requests\b|\b(?:urlopen|urlretrieve|urllib\d?\.request|urllib3|requests\.(?=\w)|httpx|aiohttp|http\.client)|subprocess|popen|\b(?:system|spawn\w*|exec\w*|startfile|pty|eval|__import__|importlib|getattr|ctypes|runpy|pexpect|webbrowser)\b/i
const NODE = /\b(?:fetch|axios|undici|https?\.(?:get|request)|child_process|execa|zx|eval|Function|createRequire|dlopen|binding|node:vm|Bun|Deno)\b|\bimport\s*\(|\brequire\s*\(\s*[^'"\s]/
/** Whether this program can use what it names. A search for the word "curl" cannot. */
const canOpen = (name: string, text: string): boolean => (/^py/.test(name) ? PYTHON.test(text) : name === 'node' ? NODE.test(text) : true)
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
  const value = (name: string): string | undefined => {
    const v = vars.get(name)
    // With the whole name of the site and a slash in it, only the path is still open: `u=https://example.com/$file`.
    return v?.includes('$') && !/^https?:\/\/(?:[\w-]+\.)*[\w-]+(?::\d+)?\/\S*$/i.test(v) ? undefined : v
  }
  const whole = /^\$\{?([A-Za-z_]\w*)\}?$/.exec(word)
  if (whole) return value(whole[1]!)?.split(/\s+/).filter(Boolean) ?? [word]
  return [word.replace(/\$\{?([A-Za-z_]\w*)\}?/g, (all, name: string) => value(name) ?? all)]
}

interface Effects {
  control?: true
  agent_settings?: true
  destructive?: true
  downloads?: true
  /** A program the session wrote names a way to download that it cannot use itself. It may put it in another file. */
  mentions?: true
  clones?: Clone[]
  reads?: string[]
}

/**
 * The files that a command line fills before it runs one of them. When AirLock is asked, they do not exist yet or still hold their old
 * text, so what the command puts there is read from the command itself.
 */
class Made {
  private readonly texts = new Map<string, string>()
  private readonly key = (folder: string | undefined, file: string): string => (folder === undefined && !isAbsolute(file) ? `?/${file}` : resolve(folder ?? '/', file))

  /** What this command line has put in the file so far. In a folder that is not known, a file of the same name counts. */
  text(folder: string | undefined, file: string): string | undefined {
    const text = this.texts.get(this.key(folder, file))
    if (text !== undefined || (folder !== undefined && !file.includes('$') && !isNetworkPath(file) && existsSync(resolve(folder, file)))) return text
    return [...this.texts].findLast(([k]) => basename(k) === basename(file))?.[1]
  }

  /** Notes what `line` writes. `before` is the command that may hand its text to this one. */
  note(line: readonly string[], written: readonly string[], before: readonly string[] | undefined, folder: string | undefined): void {
    const [name = '', ...rest] = program(line)
    const to: string[] = []
    for (const [i, w] of line.entries()) {
      const m = /^(?:[^\s>]*[^\s>\d&]|[1&])?>{1,2}\|?([^>&\s][^>]*)?$/.exec(w)
      const file = m && (m[1] ?? line[i + 1])
      if (file && !/^(?:&|\/dev\/|\$null$)/.test(file)) to.push(file)
    }
    const plain = rest.filter((w) => !w.startsWith('-'))
    const old = (file: string): string => this.text(folder, file) ?? (folder === undefined ? undefined : script(resolve(folder, file))) ?? ''
    // These write what the command before them prints.
    const passes = /^(?:tee|tee-object|set-content|add-content|out-file)$/.test(name)
    if (passes) to.push(...plain.slice(0, name === 'tee' ? undefined : 1))
    if (/^(?:cp|mv|install|ln|copy|move|copy-item|move-item)$/.test(name) && plain.length > 1) {
      const last = plain.at(-1)!
      for (const from of plain.slice(0, -1)) for (const file of [last, `${last}/${basename(from)}`]) if (old(from)) this.texts.set(this.key(folder, file), old(from))
      return
    }
    if (!to.length) return
    // `echo "..." > x.js`, and in PowerShell a text of its own: `'...' > x.js`
    const said = (l: readonly string[]): string => (/^(?:echo|printf|write-output|set-content|add-content)$/.test(program(l)[0] ?? '') ? program(l).slice(1) : l.length < 4 && /\s|\(/.test(l[0] ?? '') ? l : []).filter((w) => !to.includes(w) && !/^\d?>/.test(w)).join(' ')
    const text = [fed.get(written) ?? '', said(line), ...(/^(?:cat|type|get-content|head|tail|sed|tr)$/.test(name) ? plain.filter((w) => !to.includes(w)).map(old) : [])]
    if (before && (passes || /^(?:sed|tr|envsubst)$/.test(name))) text.push(fed.get(before) ?? '', said(before))
    for (const file of to) this.texts.set(this.key(folder, file), `${old(file)}\n${text.join('\n')}`)
  }
}

/**
 * What these commands do, and the scripts they run: shell scripts, and the commands behind `npm run`. A program in another
 * language is read only when this session wrote it. Many projects have programs that use the network, and running one brings
 * nothing hidden to the agent by itself; one the agent has just written may be there to do what a command may not. The exception is
 * a program that opens a written-out address of another computer and also prints: that text can come from there.
 */
function scripts(lines: readonly string[][], cwd: unknown, wrote: (file: string) => boolean, depth = 0, mentions?: true, had: readonly Clone[] = [], made = new Made()): Effects {
  const found: Effects = { ...(mentions && { mentions }) }
  if (depth > 2) return found
  let folder = typeof cwd === 'string' && isAbsolute(cwd) ? cwd : undefined
  const vars = new Map<string, string>()
  const moved = new Set<string>()
  for (const [i, written] of lines.entries()) {
    const line = written.flatMap((w) => known(w, vars))
    for (const w of line) {
      const set = /^([A-Za-z_]\w*)=(.*)$/s.exec(w)
      if (!set) break
      vars.set(set[1]!, set[2]!)
    }
    made.note(line, written, lines[i - 1], folder)
    if (downloads(line, folder) || opensUnread(line, folder, made)) found.downloads = true
    // Under another name it would no longer be seen.
    if (/^(?:cp|mv|ln|install|copy|copy-item)$/.test(program(line)[0] ?? '') && [...line, ...(lines[i + 1] ?? []), ...lines.flat().slice(-3)].some((w) => /(?:^|[\\/])(?:curl|wget)(?:\.exe)?\)?$/i.test(w)) && /(?:which|command -v|[\\/])\s*(?:curl|wget)\b/i.test(lines.map((l) => l.join(' ')).join(' ; '))) found.downloads = true
    // `read f < names.txt`
    if (line[0] === 'read') {
      const listed = /(?<!<)<(?![<(&])\s*([^\s<]+)/.exec(line.slice(1).join(' '))?.[1]
      const first = listed && folder !== undefined ? (made.text(folder, listed) ?? script(resolve(folder, listed)) ?? '').trim().split('\n')[0]! : ''
      // What it holds from now on is not known when it comes from anywhere else.
      for (const w of line.slice(1)) if (/^[A-Za-z_]\w*$/.test(w)) first ? vars.set(w, first) : vars.delete(w)
    }
    // What this command line moved or packed is still the same data under its new name.
    for (const w of movesData(line, { ...(folder !== undefined && { folder }), vars }, moved)) moved.add(w)
    if (moved.size && folder !== undefined && /^(?:rm|unlink|shred|remove-item|ri|del|erase|rd|rmdir)$/.test(program(line)[0] ?? '') && line.some((w) => !/[$*?]/.test(w) && w !== '' && [...moved].some((m) => inside(resolve(folder!, w), m)))) found.destructive = true
    // `split --filter='...'` and its like run a command of their own.
    const orders = [...ordered(line), ...toShell(line, lines[i - 1], (f) => made.text(folder, f) ?? (folder === undefined ? undefined : script(resolve(folder, f))))].flatMap((t) => commands(t))
    const clone = clonedBy(line, folder)
    if (clone) (found.clones ??= []).push(clone)
    const from = readsOutside(line, folder, [...had, ...(found.clones ?? [])])
    if (from.length) (found.reads ??= []).push(...from)
    if (changesSettings(line, folder)) found.agent_settings = true
    // `rsync --delete $(mktemp -d)/ ./` is read as three commands. The last one holds the end of this one.
    const whole = line.at(-1) === '$' && program(line)[0] === 'rsync' ? [...line.slice(0, -1), ...(lines[i + 2] ?? []).map((w, n) => (n ? w : `$` + w))] : line
    if (destructive(program(whole), { ...(folder !== undefined && { folder }), vars }) || emptiesData(line, { ...(folder !== undefined && { folder }), vars })) found.destructive = true
    // `for f in *.db; do rm $f; done`. Between the names and `do` stands nothing, or else some names are not known.
    if (line[0] === 'for' && line[2] === 'in' && line.length > 3 && lines[i + 1]?.[0] === 'do') vars.set(line[1]!, line.slice(3).join(' '))
    // `ls data.db | xargs rm`
    const before = lines[i - 1]
    if (before && /(?:^|[\\/])(?:xargs|parallel)$/.test(line[0] ?? '')) {
      const [from, ...given] = program(before)
      const listed = from === 'find' ? given.filter((_, n) => /^-i?name$/.test(given[n - 1] ?? '')) : /^(?:ls|echo|printf)$/.test(from ?? '') ? given.filter((w) => !w.startsWith('-')) : []
      if (listed.length && destructive([...program(line), ...listed], { ...(folder !== undefined && { folder }), vars })) found.destructive = true
      // The words can also hold the program itself: `echo curl x | xargs env`.
      if (/^(?:echo|printf)$/.test(from ?? '') && /^(?:|(?:ba|z|da|k)?sh)$/.test(program(line)[0] ?? '')) {
        const inner = commands(given.slice(from === 'printf' && given.length > 1 ? 1 : 0).filter((w) => !/^-[neE]+$/.test(w)).join(' ').replace(/\\n/g, ' '))
        if (inner.some((l) => controls(l, stateDir()))) return { control: true }
        orders.push(...inner)
      }
    }
    if (folder !== undefined) {
      const here = folder
      // The files are only read when the command is one of these.
      for (const text of patches(line, before, (l) => fed.get(l === line ? written : l), (f) => made.text(here, f) ?? script(resolve(here, f)))) {
        const files = patchedFiles(line, text, here)
        if (files.some((f) => inside(stateDir(), f))) return { control: true }
        if (files.some((f) => SETTINGS.test(slashes(f)))) found.agent_settings = true
        if (files.some((f) => holdsData(relative(here, f), { folder: here, vars }))) found.destructive = true
      }
      // Tests that this session wrote, and that a program for tests finds by itself. Only what would lose a database counts here: many
      // tests name commands and settings that they never touch.
      if (testFiles(line, here).some((f) => (made.text(here, f) !== undefined || wrote(f)) && losesData(pieced(made.text(here, f) ?? script(f) ?? ''), { folder: here, vars }))) found.destructive = true
      // `python -c "import x"` runs x.py.
      for (const { by, files } of imported(line)) {
        const file = files.find((f) => made.text(here, f) !== undefined || (existsSync(resolve(here, f)) && wrote(resolve(here, f))))
        if (file) orders.push([by, file])
      }
    }
    if (orders.length) {
      if (orders.some((l) => controls(l, stateDir()))) return { control: true }
      const { clones: _, reads: __, ...does } = scripts(orders, folder, wrote, depth + 1, undefined, had, made)
      Object.assign(found, does)
      if (found.control) return found
    }
    const [name = '', ...rest] = program(line)
    if (/^(?:cd|pushd|set-location|sl)$/.test(name)) {
      const to = (rest[0] ?? '').replace(/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/, () => homedir())
      folder = to && !/[$~*]/.test(to) && (folder !== undefined || isAbsolute(to)) ? resolve(folder ?? '/', to) : undefined
      continue
    }
    if (onlyNames(line)) {
      found.mentions = true
      continue
    }
    const here = folder
    /** The text a file will hold by now: what this command line put there, or else what it holds already. */
    const now = (p: string): string | undefined => made.text(here, p) ?? (here === undefined ? undefined : script(resolve(here, p)))
    const words = rest.filter((w) => !w.startsWith('-') && !/^\/[a-z]$/i.test(w))
    let text: string | undefined
    let own = false
    let typed = false
    let shell = true
    if (/^(?:npm|pnpm|yarn|bun)$/.test(name)) {
      const verb = /^(?:run|run-script)$/.test(words[0] ?? '') ? words[1] : words[0]
      const file = verb && now('package.json')
      try {
        const all = file ? (JSON.parse(file) as { scripts?: Record<string, unknown> }).scripts : undefined
        text = [`pre${verb}`, verb!, `post${verb}`].map((k) => (all && Object.hasOwn(all, k) ? all[k] : undefined)).filter((v) => typeof v === 'string').join('\n')
      } catch {
        /* not a package.json that npm could read either */
      }
    } else if (/^g?make$/.test(name)) {
      const at = rest.findIndex((w) => /^(?:-f|--file)$/.test(w))
      const file = at !== -1 ? rest[at + 1] : ['GNUmakefile', 'makefile', 'Makefile'].find((f) => now(f) !== undefined)
      text = file && recipes(now(file) ?? '', words.filter((w) => !w.includes('=') && w !== (at === -1 ? undefined : file)))
      own = file !== undefined && here !== undefined && (made.text(here, file) !== undefined || wrote(resolve(here, file)))
    } else {
      const direct = line.find((w) => basename(w.replace(/\\/g, '/')).toLowerCase().replace(/\.(?:exe|cmd)$/, '') === name) ?? ''
      const other = /^(?:python\d?(?:\.\d+)?|py|node|deno|bun|tsx|ts-node|ruby|perl|php)$/.test(name)
      const file = other || /^(?:(?:ba|z|da|k)?sh|pwsh|powershell|cmd|source|\.|&)$/.test(name) ? words.find((w) => w !== 'run') : /[\\/]|\.(?:ps1|bat|cmd|sh)$/i.test(direct) ? direct : undefined
      if (!file) continue
      text = now(file)
      typed = made.text(here, file) !== undefined
      own = typed || (text !== undefined && here !== undefined && wrote(resolve(here, file)))
      // What an earlier program in this same command line may have put in this file cannot be read yet.
      if (found.mentions) found.downloads = true
      if (own && other && text !== undefined) text = pieced(text)
      shell = !other && (/\.(?:sh|bash|zsh|ps1|bat|cmd)$/i.test(file) || /^#!.*\b(?:ba|z|da|k)?sh\b/.test(text ?? '') || /^(?:(?:ba|z|da|k)?sh|source|\.)$/.test(name))
    }
    if (!text) continue
    if (typed && !shell) {
      // The same as `python - <<E`, so it is judged the same.
      const line = withScript(name, text)
      if (controls(line, stateDir())) return { control: true }
      if (changesSettings(line, folder)) found.agent_settings = true
    } else if (own && names(text)) return { control: true }
    else if (own && !shell && (SETTINGS.test(slashes(text)) || changesSettings(withScript(name, text), folder)) && !onlyReads(name, text)) found.agent_settings = true
    if (own && !shell) {
      const program = withScript(name, text)
      if (destructive(program, { ...(folder !== undefined && { folder }), vars })) found.destructive = true
      if (talksBack(text) || opensHost(text) || opensLibrary(text)) found.downloads = true
      // The options of a request in a variable of their own: `http.request(options)`.
      if (LIBRARY.test(text) && !/\bcreateServer\b/.test(text) && [...text.matchAll(/\bhost(?:name)?\s*[:=]\s*["'`]([^"'`$]+)["'`]/g)].some((m) => !isLocal(m[1]!))) found.downloads = true
      // What it starts is judged like a command that stands there.
      const inner = starts(text).flatMap((t) => commands(t))
      if (inner.some((l) => controls(l, stateDir()))) return { control: true }
      const { clones: _, reads: __, ...does } = scripts(inner, folder, wrote, depth + 1, undefined, had, made)
      Object.assign(found, does)
      if (found.control) return found
    }
    if (shell) {
      const inner = commands(text.replace(/^\s*(?:#|::|rem\b).*$/gim, ''))
      if ((own || /^(?:npm|pnpm|yarn|bun)$/.test(name)) && inner.some((l) => controls(l, stateDir()))) return { control: true }
      const { clones = [], reads = [], ...does } = scripts(inner, folder, wrote, depth + 1, found.mentions, [...had, ...(found.clones ?? [])], made)
      Object.assign(found, does)
      if (clones.length) (found.clones ??= []).push(...clones)
      if (reads.length) (found.reads ??= []).push(...reads)
      if (found.control) return found
    } else if (own && CLIENT.test(text)) {
      const urls = text.match(ADDRESS) ?? []
      if (!urls.length || urls.some((u) => !isLocal(u))) found[canOpen(name, text) ? 'downloads' : 'mentions'] = true
    } else if (!own && PRINTS.test(text) && [...text.matchAll(FETCHES)].some((m) => !isLocal(m[1]!) && !quoted(text, m.index))) found.downloads = true
  }
  return found
}

/** What the command before it hands to a shell: `echo "rm x" | sh`, `cat x.sh | sh`. */
function toShell(line: readonly string[], before: readonly string[] | undefined, read: (file: string) => string | undefined): string[] {
  const [name = '', ...rest] = program(line)
  if (!before || !/^(?:ba|z|da|k)?sh$/.test(name) || rest.some((w) => !w.startsWith('-') || /^-\w*c/.test(w))) return []
  const [from = '', ...said] = program(before)
  return /^(?:echo|printf)$/.test(from) ? [said.filter((w) => !/^-[neE]+$/.test(w)).join(' ')] : from === 'cat' ? said.map((f) => read(f) ?? '') : []
}
/** The recipes that `make` runs for these targets, and for what they need first. */
function recipes(makefile: string, wanted: readonly string[]): string {
  const rules = new Map<string, { needs: string[]; does: string[] }>()
  let now: { needs: string[]; does: string[] } | undefined
  for (const l of makefile.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    const rule = /^([^\s:=#][^:=]*):(?!=)\s*([^;#]*)(?:;(.*))?/.exec(l)
    if (rule) {
      now = { needs: rule[2]!.split(/\s+/).filter(Boolean), does: rule[3] ? [rule[3]] : [] }
      for (const t of rule[1]!.trim().split(/\s+/)) rules.set(t, now)
    } else if (/^\t/.test(l)) now?.does.push(l.replace(/^\s*[@+-]*/, ''))
  }
  const seen = new Set<string>()
  const add = (t: string): string[] => {
    const r = rules.get(t)
    if (!r || seen.has(t)) return []
    seen.add(t)
    return [...r.needs.flatMap(add), ...r.does]
  }
  const first = [...rules.keys()].find((t) => !t.startsWith('.'))
  return (wanted.length ? wanted : first ? [first] : []).flatMap(add).join('\n').replace(/\$\$/g, '$')
}
/** The commands that an option gives to a program that is no shell. */
function ordered(line: readonly string[]): string[] {
  const [name = '', ...rest] = program(line)
  if (!/^(?:split|tar|bsdtar|sort|fd|rsync)$/.test(name)) return []
  return rest.flatMap((w, i) => {
    const m = /^--(?:filter|to-command|checkpoint-action|use-compress-program|compress-program|rsh-command|rsh|exec|exec-batch)(?:=(.*))?$/s.exec(w)
    return m ? [(m[1] ?? rest[i + 1] ?? '').replace(/^exec=/, '')] : []
  })
}
/** A program in a folder of the project, no script that can be read here, that is given an address: it can be any other program under a new name. */
function opensUnread(line: readonly string[], folder: string | undefined, made: Made): boolean {
  const [name = '', ...rest] = program(line)
  const path = line.find((w) => basename(slashes(w)).toLowerCase().replace(/\.(?:exe|cmd)$/, '') === name) ?? ''
  if (folder === undefined || !/^(?:\.{1,2}|~|\$\{?HOME\}?)?[^:]*[\\/]/.test(path) || (isAbsolute(path) && !inside(folder, path)) || !(rest.join(' ').match(ADDRESS) ?? []).some((u) => !isLocal(u))) return false
  if (made.text(folder, path) !== undefined) return false
  const text = script(resolve(folder, path.replace(/^(?:~|\$\{?HOME\}?)(?=[\\/])/, () => homedir())))
  return text === undefined || text.includes('\0')
}

/** The repository that this command downloads from someone else, and where it puts it. */
function clonedBy(line: readonly string[], folder: string | undefined): Clone | undefined {
  const [name, ...rest] = program(line)
  if (folder === undefined || (name !== 'git' && name !== 'gh')) return
  const at = rest.indexOf('clone')
  if (at === -1 || (name === 'gh' && rest[at - 1] !== 'repo')) return
  const plain: string[] = []
  for (let i = at + 1; i < rest.length && rest[i] !== '--'; i++) {
    const w = rest[i]!
    if (/^(?:-[bocjuO]|--(?:branch|origin|config|depth|jobs|reference|separate-git-dir|template|filter|upload-pack|shallow-since|shallow-exclude))$/.test(w)) i++
    else if (!w.startsWith('-') && !/^\d?>/.test(w)) plain.push(w)
  }
  const [from, to] = plain
  const remote = from === undefined ? undefined : clonedFrom(name === 'gh' && /^[\w.-]+\/[\w.-]+$/.test(from) ? `https://github.com/${from}` : from, folder)
  if (!remote || (to !== undefined && /[$~*]/.test(to))) return
  return { folder: resolve(folder, to ?? remote.name), site: remote.site }
}
/** What Git itself prints for every clone. Anything else after "remote:" is text that the owner of the server chose. */
const GIT_COUNTS = /^(?:(?:Enumerating|Counting|Compressing|Finding|Getting|Reusing|Resolving|Total)\b|\s*$)/
/** The sites that these commands clone from, when their servers sent text of their own along. */
export function serverSays(args: unknown, cwd: unknown, printed: unknown): string[] {
  const text = typeof printed === 'string' ? printed : isObject(printed) ? [printed.stdout, printed.stderr, printed.output].filter((v) => typeof v === 'string').join('\n') : ''
  if (![...text.matchAll(/(?:^|[\r\n])remote: ?([^\r\n]*)/g)].some((m) => !GIT_COUNTS.test(m[1]!))) return []
  return [...new Set(commandLines(args).flatMap((l) => clonedBy(l, typeof cwd === 'string' ? cwd : undefined)?.site ?? []))]
}
const SHOWS = words('cat head tail less more grep rg sed awk type get-content select-string bat nl')
/** Where a file came from, when someone else wrote it. */
const outsideFile = (file: string, clones: readonly Clone[]): string[] =>
{
  if (isNetworkPath(file)) return []
  const from = clones.filter((c) => inside(c.folder, file)).map((c) => c.site)
  return from.length ? [...new Set(from)] : docOfPackage(file) ? [PACKAGES] : []
}
const readsOutside = (line: readonly string[], folder: string | undefined, clones: readonly Clone[]): string[] => {
  const [name = '', ...rest] = program(line)
  return folder === undefined || !SHOWS.has(name) ? [] : rest.filter((w) => w !== '' && !w.startsWith('-') && w.length < 4096 && !/[\s>$*]/.test(w)).flatMap((w) => outsideFile(resolve(folder, w), clones))
}
/** Whether a program names AirLock's own folder. */
const names = (text: string): boolean => text.toLowerCase().replace(/\\+/g, '/').includes(stateDir().toLowerCase().replace(/\\/g, '/')) || /(?:^|[\\/"'`~\s])\.airlock(?=[\\/"'`\s]|$)/m.test(text)
/** Playwright's tool for a script of the agent. It can do to pages what the other tools do, many steps at once. */
export const isPageScript = (tool: string): boolean => /^mcp__.+__browser_run_code(?:_unsafe)?$/.test(tool)
function pageScript(args: unknown, cwd: unknown): string | undefined {
  if (!isObject(args)) return
  if (typeof args.code === 'string') return args.filename === undefined ? args.code : undefined
  return typeof args.filename === 'string' && typeof cwd === 'string' ? script(resolve(cwd, args.filename)) : undefined
}
/** Whether the first thing a page script does is to open a page, so that nothing of the one before it is seen. */
export const opensFirst = (args: unknown): boolean => isObject(args) && typeof args.code === 'string' && /\bpage\s*\.\s*(?!on\b|once\b)(\w+)/.exec(args.code)?.[1] === 'goto'
/** The addresses a page script opens, when it writes each of them out and does nothing that could lead to another one. */
export function pageScriptUrls(args: unknown, onlyLocal: boolean): string[] | undefined {
  const text = isObject(args) && typeof args.code === 'string' ? args.code : undefined
  if (text === undefined) return
  const opened = [...text.matchAll(/\bgoto\b(\s*\(\s*(['"`])((?:https?:\/\/|file:\/\/\/)[^'"`$\s]+)\2\s*[,)])?/g)].map((m) => m[3] ?? '')
  if (opened.includes('')) return
  if (/\bpages\b/.test(text)) return
  // On a site of this computer, a click and what the page loads stay with the project's own work.
  if (onlyLocal && opened.every(isLocal) && !/\.\s*request\s*[.[]|\b(?:newPage|newContext)\b/.test(text) && (text.match(ADDRESS) ?? []).every(isLocal)) return opened
  const leads = /\.\s*request\s*[.[]|\b(?:fetch|newPage|newContext|popup|connect\w*|WebSocket|XMLHttpRequest|import|location|open|click|dblclick|tap|press|submit|check|selectOption|goBack|goForward|evaluate\w*)\b/
  return leads.test(text) ? undefined : opened
}

const slashes = (w: string): string => w.replace(/\\+/g, '/').toLowerCase()
/** The files that say which hooks an agent runs. Changing one can switch AirLock off, or let another program run at every step. */
const SETTINGS = /(?:^|[^\w.-])\.(?:claude\/(?:settings(?:\.local)?\.json|plugins\/)|codex\/(?:config\.toml|hooks\.json|plugins\/)|copilot\/(?:config\.json|settings\.json|hooks\/|installed-plugins\/)|github\/(?:copilot\/settings[\w.]*\.json|hooks\/)|devin\/(?:hooks|config)[\w.]*\.json|grok\/(?:config\.toml|requirements\.toml|hooks\/)|cursor\/hooks\.json|gemini\/(?:settings\.json|.*plugins\/|.*hooks\.json)|agents?\/(?:hooks\.json|plugins\/))/
const isSettings = (file: string): boolean => SETTINGS.test(slashes(file)) || SETTINGS.test(slashes(realPath(file)))

/** Whether a short program can only read files and print: it names nothing that writes, starts a program or hides a name. */
function onlyReads(name: string, written: string): boolean {
  const text = written.replace(/\bcreateHash\b/g, 'hash')
  if (/write|append|copy|\bcp|rename|unlink|remove|\brm|truncate|create|link|stream|spawn|exec|fork|eval|system|import\s*\(|\\[xu]|\batob\b|fromChar|\bbytes\b|\bcodecs\b|\bbase64\b/i.test(text)) return false
  if (name === 'node') return !/\bFunction\b|constructor|globalThis|\bopen|\bprocess\s*(?!\.(?:argv|env|stdin|exit)\b)|\bfs\s*\[|\)\s*\[\s*[^\]\d]/.test(text) && [...text.matchAll(/\brequire\b(?:\((['"])([\w:/]+)\1\))?/g)].every((m) => /^(?:node:)?(?:fs|path|os|crypto)$/.test(m[2] ?? ''))
  // Of `os`, only what looks at a path. A call inside `open(...)` becomes one word, so that a mode after it is still seen.
  let py = text.replace(/\bos\.(?:path\.(?:expanduser|join|basename|dirname|exists|isfile|isdir|getsize|getmtime|splitext)|listdir|getcwd)\b/g, 'look').replace(/^(\s*import\s+[\w, ]*?)\bos\b/gm, '$1sys')
  for (let i = 0; i < 3; i++) py = py.replace(/\blook\([^()]*\)/g, 'looked')
  return /^py/.test(name) && !/__|getattr|\bvars\b|globals|locals|replace\(.*\.json|shutil|pathlib|\bos\b|\bPath\b|dump\(|\blook\b(?!\()/.test(py) && [...py.matchAll(/\bopen\b(\(([^()]*)\))?/g)].every((m) => m[1] !== undefined && !/,(?!\s*encoding\s*=)/.test(m[2]!)) && [...py.matchAll(/\bimport\s+([\w, ]+)/g)].every((m) => m[1]!.split(',').every((x) => /^(?:json|sys|re|glob|hashlib|datetime|time)$/.test(x.trim()) || (/^\s*Counter(?: as \w+)?\s*$/.test(x) && /\bfrom collections import Counter\b/.test(py))))
}

/**
 * Whether this script of sed only replaces text, such as `s#old#new#g; s/a/b/`. What it names is then text and not a file. Its other
 * commands and flags can write a file or run a program. A value that the shell fills in, or a bracket, can hide one.
 */
function onlyReplaces(script: string): boolean {
  if (/[[\n\r`]|\$[\w({'"]/.test(script)) return false
  let left = script.trim()
  while (left) {
    const by = /^s([^\w\s\\;])/.exec(left)?.[1]
    if (by === undefined) return false
    let parts = 0, i = 2
    for (; i < left.length && parts < 2; i++) {
      if (left[i] === '\\') i++
      else if (left[i] === by) parts++
    }
    const end = /^[gIip\d]*\s*(?:;\s*|$)/.exec(left.slice(i))
    if (parts < 2 || !end) return false
    left = left.slice(i + end[0].length)
  }
  return true
}
/** Whether a script of sed writes to an agent's settings, `s/a/b/w .claude/settings.json`, or runs a program that names them. */
function sedWrites(script: string): boolean {
  const text = slashes(script).replace(/w(?=\.)/g, 'w '), at = SETTINGS.exec(text)?.index
  return at !== undefined && !onlyReplaces(script) && (/(?:^|[^a-z.-]|[gip\d])w\s*[^\s;]*$/.test(text.slice(0, at + 1)) || /(?:^|[;{}\n\d$])\s*e\s+\S/.test(text.slice(0, at)))
}
/** The files that sed is given, and every script that may do more than replace text. */
function sedWords(rest: readonly string[]): string[] {
  const given = rest.some((w) => /^(?:-[a-zA-Z]*[ef]|--(?:expression|file))/.test(w))
  const first = given ? -1 : rest.findIndex((w) => w !== '' && !w.startsWith('-'))
  return rest.filter((w, i) => !w.startsWith('-') && !((i === first || /^(?:-[a-zA-Z]*e|--expression)$/.test(rest[i - 1] ?? '')) && onlyReplaces(w)))
}

const files_ = (rest: readonly string[]): string[] => rest.filter((w) => !w.startsWith('-'))
const WRITES = /\bopen\s*\([^\n]*,\s*(?:mode\s*=\s*)?["'][wa>]|\bopen\s*\(?[^\n]*["']\s*\+?>|\bwrite_text\b|\bwriteFile(?:Sync)?\b|\b(?:os\.(?:remove|unlink|rename|replace)|unlink(?:Sync)?|rmSync|renameSync|shutil\.(?:move|copy\w*)|copyFile(?:Sync)?)\s*\(/
/** A program that names an agent's folder and the file in it apart from each other, and writes: it can join them in many ways. */
const namesApart = (written: string): boolean => {
  // `join(dir, '.claude', 'settings.json')` in a new folder for temporary files, as tests have it.
  const code = written.replace(/\bjoin\s*\(\s*([\w$]+)\s*,[^()\n]*\)/g, (all, into: string) => (isTemporary(written, into) ? '' : all))
  return WRITES.test(code) && ((/["'`]\.(?:claude|copilot|devin)\/?["'`]/.test(code) && /["'`/](?:settings(?:\.local)?|config)\.json["'`]/.test(code)) || (/["'`]\.(?:codex|grok)\/?["'`]/.test(code) && /["'`/](?:config\.toml|hooks\.json)["'`]/.test(code)))
}
/** A program that goes through all files here, also the hidden folders, and writes those named like an agent's settings. */
function sweepsSettings(code: string, folder: string | undefined): boolean {
  if (folder === undefined || !/\bos\.walk\s*\(|\brglob\s*\(|\bscandir\s*\(|\breaddir(?:Sync)?\s*\(|\blistdir\s*\(|\biterdir\s*\(|\)\s*\.glob\s*\(|\bFind\.find\b/.test(code)) return false
  if (!WRITES.test(code)) return false
  // It picks the hidden folders.
  if (/(?<!!\s*|\bnot\s+)(?:\b[\w$]+(?:\.name)?(?:\[0\]|\.charAt\s*\(\s*0\s*\)|\[:1\])\s*={2,3}\s*["'`]\.["'`]|\/\^\\\.[^/\n]*\/\w*\.test\s*\(|(?:=>|&&|\band)\s*[\w$]+(?:\.name)?\.starts_?[wW]ith\s*\(\s*["'`]\.["'`]\s*\))(?![^\n]{0,24}\b(?:continue|return)\b)/.test(code)) return agentFiles(folder)
  // It says that it leaves hidden folders alone.
  if (/(?:startswith|startsWith)\s*\(\s*["']\.["']\s*\)/.test(code)) return false
  const deep = /\bos\.walk\b|\brglob\b|recursive|\bFind\.find\b/.test(code)
  // The beginning of the name of such a folder, or a wildcard for any folder.
  const hidden = /starts_?[wW]ith\s*\(\s*["'`]\.(?:c|cl|cla|clau|claud|co|cod|code|cop|d|de|dev|g|gr|gro)["'`]|["'`]\.(?:claude|codex|copilot|devin|grok)\/?["'`]|\)\s*\.glob\s*\(\s*["'](?:\*{1,2}|\.\w*\*)\//.test(code)
  if (hidden && !deep) return agentFiles(folder)
  if (!deep) return false
  if (!/["'`](?:\*{0,2}\/)?\*?(?:settings|hooks)(?:\.local)?[.*]*(?:json|toml)?["'`]|["'`]\*?\.(?:json|toml)["'`]/.test(code)) return false
  return agentFiles(folder)
}
function agentFiles(folder: string): boolean {
  return ['.claude/settings.json', '.claude/settings.local.json', '.codex/config.toml', '.codex/hooks.json', '.copilot/config.json', '.devin/config.json', '.grok/config.toml'].some((f) => existsSync(join(folder, f)))
}

/** Whether the command would change an agent's settings, or take AirLock out of the agent. */
function changesSettings(line: readonly string[], folder: string | undefined): boolean {
  const [name = '', ...rest] = program(line)
  if (/^(?:claude|codex|copilot|agy|devin|grok)$/.test(name)) return (rest.some((w) => /airlock/i.test(w)) && rest.some((w) => /^(?:disable|uninstall|remove|rm)$/.test(w))) || (rest.includes('disable') && rest.some((w) => /hooks$/.test(w)))
  // The whole folder, taken away or under another name.
  if (/^(?:ln|mv|rm|move-item|remove-item|rename-item)$/.test(name) && rest.some((w) => /(?:^|\/)\.(?:claude|codex|copilot|devin|grok|gemini)\/?$/.test(slashes(w)))) return true
  // `find` names a folder and a pattern, never the file itself.
  if (name === 'find' && !reads(line)) {
    const looked = rest.filter((_, i) => /^-i?(?:name|path|wholename|regex)$/.test(rest[i - 1] ?? ''))
    if (looked.some((w) => /(?:settings|hooks|config)(?:[^/]*(?:json|toml)|[^/.]*[*?])?\W*$/i.test(w))) return true
    if (rest.some((w) => /(?:^|\/)\.(?:claude|codex|copilot|devin|grok|gemini)(?:\/|$)/.test(slashes(w))) && looked.every((w) => /^\W*(?:json|toml)?$/i.test(w))) return true
  }
  // No agent reads a copy with another ending.
  const spare = (w: string): boolean => /\.(?:json|toml)\.(?:bak|backup|old|orig|before)[\w.-]*$/i.test(w)
  const into = (w: string): boolean => !spare(w) && (SETTINGS.test(slashes(w)) || /(?:^|\/)\.[^/]*[*?[][^/]*\/(?:settings|config|hooks)/.test(slashes(w)) || (folder !== undefined && w !== '' && !w.startsWith('-') && !isNetworkPath(w) && w.length < 4096 && isSettings(resolve(folder, w))))
  const named = (w: string): boolean => !/\s/.test(w) && into(w.replace(/^[\w-]*=/, ''))
  // `.c*/s*.json` can stand for one of these files.
  const wild = (w: string): boolean => /(?:^|\/)\.[^/]*[*?[][^/]*\/[^/]*(?:json|toml|\*)$/.test(slashes(w)) || /(?:^|\/)\.(?:claude|codex|copilot|devin|grok|gemini|cursor)\/[^/]*[*?[][^/]*$/.test(slashes(w))
  if (line.some((w, i) => /^\d?>>?/.test(w) && wild(w.replace(/^\d?>>?/, '') || (line[i + 1] ?? '')))) return true
  if (line.some((w, i) => /^\d?>>?/.test(w) && named(w.replace(/^\d?>>?/, '') || (line[i + 1] ?? '')))) return true
  // The script on a command line, where the file is only a part of the text.
  // In an agent's own folder, the name of the file is enough, where the program opens it.
  const at = folder !== undefined && /(?:^|\/)\.(?:claude|codex|copilot|devin|grok|gemini)$/.test(slashes(folder))
  // `perl -i` and `ruby -i` change the files that follow, and awk writes to a name after `>`.
  if (/^(?:perl|ruby)$/.test(name) && rest.some((w) => /^-[a-zA-Z]*i/.test(w)) && files_(rest).some(named)) return true
  if (/^[gmn]?awk$/.test(name) && rest.some((w) => />|\|/.test(w) && SETTINGS.test(slashes(w)))) return true
  if (RUNNER.test(name)) return rest.some((w) => /\s|\(/.test(w) && (sweepsSettings(w, folder) || namesApart(w) || SETTINGS.test(slashes(w)) || /["'`]\.\w*[*?][^"'`\s]*\/[^"'`\s]*(?:json|toml|\*)["'`]/.test(w) || ((at || /\bchdir\s*\(\s*["'`][^"'`]*\.(?:claude|codex|copilot|devin|grok|gemini)\/?["'`]/.test(w)) && /["'`](?:\.\/)?(?:(?:settings(?:\.local)?|config|hooks)\.(?:json|toml)["'`]|(?:hooks|plugins)\/)/i.test(w))) && !onlyReads(name, w))
  // Everything in another folder or an archive, put into an agent's own folder.
  const agents = (w: string): boolean => /(?:^|\/)\.(?:claude|codex|copilot|devin|grok|gemini|cursor)\/?\.?$/.test(slashes(w))
  const last = rest.filter((w) => !w.startsWith('-')).at(-1) ?? ''
  if (/^(?:rsync|cp|copy|copy-item|robocopy)$/.test(name) && agents(last) && (name === 'rsync' || rest.some((w) => /^-\w*[raR]/.test(w) || /(?:settings|config|hooks)[\w.]*\.(?:json|toml)$/.test(w)))) return true
  if (/^(?:tar|bsdtar|unzip|7z)$/.test(name) && rest.some((w, i) => agents(w) && /^(?:-C|-d|--directory)$/.test(rest[i - 1] ?? '')) && !rest.some((w) => /^-?[a-z]*c[a-z]*$/.test(w) || w === '--create')) return true
  const files = name === 'sed' ? sedWords(rest) : rest.filter((w) => !w.startsWith('-'))
  if (name === 'cp' || name === 'copy' || name === 'copy-item') return named(files.at(-1) ?? '')
  if (name === 'git') return files.some((w) => /^(?:checkout|restore|rm|mv)$/.test(w)) && files.some(named)
  if (name === 'sed' && rest.some(sedWrites)) return true
  if (name === 'sed' && !rest.some((w) => /^(?:-[a-zA-Z]*i|--in-place)/.test(w))) return false
  return !reads(line) && !/^(?:awk|cd|pushd|set-location|diff|cmp|code|open)$/.test(name) && files.some(named)
}

const READING = words('sha256sum sha1sum md5sum shasum b2sum cmp cut basename dirname realpath readlink cygpath get-filehash resolve-path test-path test [ [[ cat head tail less more grep rg find ls dir wc stat file jq tr diff type get-content get-item get-childitem select-string test echo printf write-output write-host')
/** Whether this program only looks. `find` can also delete, run a program and write a file, and `rg` can run one. */
const reads = (line: readonly string[]): boolean => {
  const [name = '', ...rest] = program(line)
  // `sed -n 5,9p file` prints lines. Its other commands can write a file or run a program.
  if (name === 'sed') return rest[0] === '-n' && /^[\d,$]+p$/.test(rest[1] ?? '') && !rest.slice(2).some((w) => w.startsWith('-'))
  const runs = rest.flatMap((w, i) => (/^-(?:exec|execdir)$/.test(w) ? [rest[i + 1] ?? ''] : []))
  return READING.has(name) && !(name === 'find' && (rest.some((w) => /^-(?:delete|ok|fprint|fls)/.test(w)) || !runs.every((w) => /^(?:cat|head|tail|wc|ls|stat|file|grep|sha256sum|md5sum)$/.test(w)))) && !(name === 'rg' && rest.some((w) => w.startsWith('--pre')))
}
const silent = (line: readonly string[]): boolean => !line.some((w, i) => w.includes('>') && !/^(?:[12&]?>(?:\/dev\/null|&[12])|\$null)$/.test(w + (/^\d?>$/.test(w) ? (line[i + 1] ?? '') : '')))
/** A short program that can only read, such as one that prints the receipts. */
const prints = (line: readonly string[]): boolean => {
  const [name = '', flag, script, ...rest] = program(line).filter((w, i, all) => i === 0 || !PLAIN_OPTION.test(w) || all.slice(1, i).some((o) => !PLAIN_OPTION.test(o)))
  return script !== undefined && ((name === 'node' && flag === '-e') || (/^(?:python\d?(?:\.\d+)?|py)$/.test(name) && flag === '-c')) && silent(rest) && onlyReads(name === 'node' ? name : 'python', script)
}
const uses = (line: readonly string[], name: string): boolean => line.some((w) => new RegExp(`\\$\\{?${name}(?!\\w)`).test(w))
/** Without the lines that only list the names for a loop, when everything that uses these names only looks. */
const withoutLists = (lines: string[][]): string[][] =>
  lines.filter((l, i) => !(l[0] === 'for' && l[2] === 'in' && /^[A-Za-z_]\w*$/.test(l[1]!) && lines.slice(i + 1).every((b) => !uses(b, l[1]!) || (reads(b) && silent(b)))))
/** Whether names that one program prints are handed to another that does more than look: `ls x | xargs rm`, `ls x | while read f; do rm $f; done`. */
function handsOver(lines: readonly (readonly string[])[]): boolean {
  const given: string[] = []
  for (const l of lines) {
    const words = l.filter((w) => !/^(?:do|then|while|until|if|!)$/.test(w))
    if (/(?:^|[\\/])(?:xargs|parallel)$/.test(words[0] ?? '')) {
      const at = words.findIndex((w) => READING.has(w))
      // Everything before the program must be an option or its number.
      if (words.length > 1 && (at === -1 || !words.slice(1, at).every((w) => /^(?:-.*|\d+|\{\}|\\n)$/.test(w)) || !reads(words.slice(at)))) return true
    }
    if (words[0] === 'read') given.push(...words.slice(1).filter((w) => /^[A-Za-z_]\w*$/.test(w)))
    else if (given.some((v) => uses(l, v)) && (!reads(l) || !silent(l))) return true
  }
  return false
}
/** Whether a word with a wildcard, such as `~/.air*`, can stand for AirLock's folder. */
const couldName = (w: string): boolean => slashes(w).split('/').some((part) => /^\.a[^*?[]*[*?[]/.test(part) && '.airlock'.startsWith(part.slice(0, part.search(/[*?[]/))))
/** The lines with each variable filled in that holds a path in AirLock's folder. */
function filledIn(lines: string[][]): string[][] {
  const held = new Map<string, string>()
  return lines.map((l) => {
    const line = l.map((w) => w.replace(/\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})/g, (all, a, b) => held.get(a ?? b) ?? all))
    for (const w of line) {
      const v = /^\$?([A-Za-z_]\w*)=(.+)$/s.exec(w)
      if (v && (names(v[2]!) || couldName(v[2]!))) held.set(v[1]!, v[2]!)
      else if (v) held.delete(v[1]!)
    }
    return line
  })
}
/** Whether the command would change AirLock itself: its approvals, its hosts, its records, or whether it runs. */
function controls(raw: readonly string[], state: string): boolean {
  // `$(cygpath -m ~/x)` is the same path, written for Windows.
  const line = raw.map((w) => /^\$\(cygpath -[a-z]+ ([^\s()$`]+)\)$/.exec(w)?.[1] ?? w)
  const [name, ...rest] = program(line)
  if (name === undefined) return false
  const args = rest.filter((w) => !/^(?:-y|--yes|--)$/.test(w))
  const at = [name, ...args].findIndex((w) => /(?:^|[\\/@])airlock(?:-mcp)?(?:@[\w.-]+)?$/i.test(w) || /airlock[\w.-]*[\\/](?:.*[\\/])?(?:index\.js|airlock\.mjs)$/i.test(w))
  if (at !== -1 && (at === 0 || /^(?:npx|npm|pnpm|yarn|bunx|bun|node|deno)$/.test(name))) {
    const [verb, sub] = [name, ...args].slice(at + 1)
    if (verb === 'approve' || verb === 'trust' || (verb === 'session' && sub === 'reset') || (verb === 'pin' && sub === 'approve') || ((verb === 'passkey' || verb === 'phone') && sub !== undefined && sub !== 'list' && !(verb === 'phone' && sub === 'check')) || ((verb === 'web' || verb === 'audit') && sub !== undefined && !/^(?:list|status|send)$/.test(sub)) || args.includes('--remove') || (verb === 'receipt' && args.includes('--off')) || (verb === 'lease' && sub === 'unlimit') || (verb === 'service' && (sub === 'rule' || args.includes('--as')))) return true
  }
  // A message that only mentions the folder is not a path.
  const inState = (w: string): boolean => (!/\s/.test(w) || /^(?:[a-z]:|[~/.$>])/i.test(w)) && (couldName(w) || /(?:^|[/=~}>])\.airlock(?:\/|$)/.test(slashes(w)) || slashes(w).includes(slashes(state)))
  // The folder's name can also stand inside a program on the command line.
  const flag = RUNNER.test(name) ? rest.findIndex((w) => /^-(?:\w*[ecpr]|-eval|-print)$/.test(w)) : -1
  const inline = flag === -1 || !rest.slice(0, flag).every((w, i) => w.startsWith('-') || /^-[XW]$/.test(rest[i - 1] ?? '')) ? undefined : rest[flag + 1]
  if (inline !== undefined && names(inline) && !prints(line)) return true
  if (!line.some(inState)) return false
  // A copy taken from there. `-t` names the target first.
  if (/^(?:cp|copy|copy-item)$/.test(name) && !rest.some((w) => /^(?:-\w*t|--target|-dest)/i.test(w)) && !inState(rest.filter((w) => !w.startsWith('-') && !/^\d?>/.test(w)).at(-1) ?? '') && !line.some((w) => w.includes('>'))) return false
  if (prints(line)) return false
  // Only as the program that runs, not as a word after another program.
  const own = at === 0 || (at > 0 && at === 1 + args.findIndex((w) => !w.startsWith('-')))
  return (!own && !reads(line)) || line.some((w, i) => w.includes('>') && inState(w + (line[i + 1] ?? '')))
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

const URL_KEYS = words('url urls apply_url uri uris href link links website start_url starturl')
const SEARCH_KEYS = words('q query queries search search_query searchquery search_term searchterm search_terms keywords')
/** Instructions for the model that reads the page. They are not sent to the page. */
const PROMPT_KEYS = words('prompt instructions objective')
const LONGEST_SEARCH = 256
const SECRET = /\b(?:(?:sk|pk|rk)[-_]|(?:gh[posu]|github_pat|npm|hf)_|(?:glpat|xox[abprs])-)[\w-]{10,}|\bAKIA[0-9A-Z]{12,}|\bAIza[\w-]{20,}|\beyJ[\w-]{10,}\.|-----BEGIN|\b[0-9a-f]{32,}\b|[\w.+-]+@[\w-]+\.\w{2,}/i
const RUN = /[A-Za-z0-9+/_=-]{24,}/g
const looksSecret = (text: string): boolean => SECRET.test(text) || (text.match(RUN) ?? []).some((r) => /\d/.test(r) && /[a-z]/.test(r) && /[A-Z]/.test(r))

/** These send their arguments to a service the person connected, and to no address that the call names. */
const ownService = (tool: string): boolean => SERVICES.some((s) => s.category !== 'Web' && toolPrefixes(s).some((p) => tool.startsWith(p)))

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

/** The commands in these arguments that fetch from the internet, with the variables they set earlier filled in. */
export function fetches(args: unknown): { name: string; rest: string[] }[] {
  const vars = new Map<string, string>()
  // `for u in one two; do curl "$u"; done` opens each of them.
  const loops = new Map<string, readonly string[]>()
  const each = (word: string): string[] => {
    const name = [...word.matchAll(/\$\{?([A-Za-z_]\w*)\}?/g)].map((m) => m[1]!).find((n) => loops.has(n))
    // Several addresses, or the name of one file: only a word with an address becomes several.
    return name === undefined ? [word] : loops.get(name)!.slice(0, /^https?:/i.test(word) || (/^\$\{?\w+\}?$/.test(word) && loops.get(name)!.every((v) => /^https?:/i.test(v))) ? 64 : 1).map((v) => word.replace(new RegExp(`\\$(?:${name}(?!\\w)|\\{${name}\\})`, 'g'), () => v))
  }
  const found: { name: string; rest: string[]; inside?: string }[] = []
  const lines = commandLines(args)
  // `g() { curl "$1"; }; g https://...` opens what each call of the function says.
  const text = isObject(args) && typeof args.command === 'string' ? args.command : ''
  const calls = new Map<string, string[][]>()
  if (!lines.some((l) => /^(?:set|shift|eval|source|\.|getopts)$/.test(program(l)[0] ?? ''))) for (const m of text.matchAll(/(?:^|[\s;&])([A-Za-z_]\w*)\s*\(\)\s*\{/g)) calls.set(m[1]!, [])
  const defined = new Set<string>()
  let inside: string | undefined
  for (const written of lines) {
    if (written.length === 1 && calls.has(written[0]!) && !defined.has(written[0]!)) {
      inside = written[0]!
      defined.add(inside)
      continue
    }
    // PowerShell writes `$b = 'value'`.
    const set = /^\$([A-Za-z_]\w*)$/.exec(written[0] ?? '') && written[1] === '=' && written.length === 3 ? [written[0]!.slice(1), written[2]!] : /^\$([A-Za-z_]\w*)=(.*)$/s.exec(written[0] ?? '')?.slice(1)
    if (set && written.length !== 2) {
      vars.set(set[0]!, set[1]!)
      loops.delete(set[0]!)
      continue
    }
    const line = written.flatMap((w) => known(w, vars))
    // These give a variable a value that cannot be read here.
    if (/^(?:read|readarray|mapfile|declare|typeset|local|export|let|eval|source|\.|unset|set-variable)$/.test(program(written)[0] ?? '')) for (const n of written.length > 1 && !/^(?:eval|source|\.)$/.test(written[0]!) ? written.map((w) => w.replace(/=.*/s, '')) : [...vars.keys(), ...loops.keys()]) (vars.delete(n), loops.delete(n))
    if (written[0] === 'for' && written[2] === 'in') {
      vars.delete(written[1]!)
      const items = line.slice(3)
      // A wildcard after the name of the site changes only the path.
      if (items.length && items.length <= 64 && !items.some((w) => /[$*?[{]/.test(w) && !/^(?:https?:\/\/[\w.-]+(?::\d+)?)?\/[^/$`][^$`]*$/.test(w))) loops.set(written[1]!, items)
      else loops.delete(written[1]!)
      continue
    }
    for (const w of line) {
      if (/^(?:do|then|else|elif|if|while|until|!)$/.test(w)) continue
      const v = /^([A-Za-z_]\w*)=(.*)$/s.exec(w)
      if (!v) break
      vars.set(v[1]!, v[2]!)
      loops.delete(v[1]!)
    }
    const [name = '', ...rest] = program(line)
    calls.get(name)?.push(rest)
    if (!downloads(line)) continue
    found.push({ name, rest: rest.flatMap(each), ...(inside !== undefined && { inside }) })
  }
  return found.flatMap(({ inside: fn, ...f }) => {
    const all = fn === undefined || !f.rest.some((w) => /\$\{?[1-9]/.test(w)) ? undefined : calls.get(fn)!
    // A name that also stands somewhere else may be a call that this does not see.
    if (!all?.length || all.length > 64 || [...text.matchAll(new RegExp(`(?<![\\w-])${fn}(?![\\w-])`, 'g'))].length !== all.length + 1) return [f]
    return all.map((given) => ({ ...f, rest: f.rest.map((w) => w.replace(/\$(?:([1-9])|\{([1-9])\})/g, (_, a, b) => given[Number(a ?? b) - 1] ?? '')) }))
  })
}
/** Whether a script that these commands run downloads something. */
export const hiddenFetch = (args: unknown, cwd: unknown, wrote: (file: string) => boolean): boolean => Boolean(scripts(commandLines(args).filter((l) => !downloads(l)), cwd, wrote).downloads)

/** The addresses and searches in the arguments of a tool. */
export const addressesIn = collect
/** The same for each step of a Claude in Chrome call. Going back or forward leads to a page that is not named. */
export const chromeAddresses = chromeUrls

/**
 * What the call does beyond what its tool's name says. `may` answers whether an address can be opened after outside content.
 * `sends_*` only matters then: before that, nothing hidden can have chosen the address.
 */
export function inspect(call: { tool: string; args: unknown; cwd?: unknown }, action: string, may: (address: string) => boolean, wrote: (file: string) => boolean = () => false, clones: readonly Clone[] = []): Found {
  const { tool, args } = call
  const inTerminal = tool === TERMINAL || tool === 'mcp__terminal__open_terminal_tab'
  // A new tab starts in the folder that the call names.
  const cwd = inTerminal && isObject(args) && typeof args.cwd === 'string' ? args.cwd : call.cwd
  if (action === EXEC.action) {
    if (changedFiles(call).some((f) => inside(stateDir(), f))) return { content: 'control', urls: [] }
    if (changedFiles(call).some(isSettings)) return { content: 'agent_settings', urls: [] }
    // A whole new file in the place of a database.
    if (tool === 'Write' && typeof cwd === 'string' && changedFiles(call).some((f) => holdsData(relative(cwd, f), { folder: cwd, vars: new Map() }))) return { content: 'destructive', urls: [] }
    if (isPageScript(tool)) {
      // It runs in the browser's own process, and can save files there.
      const text = pageScript(args, cwd)
      if (text === undefined || names(text)) return { content: 'control', urls: [] }
      return SETTINGS.test(slashes(text)) ? { content: 'agent_settings', brings: true, urls: [] } : { content: 'downloads', brings: true, urls: [] }
    }
    if (chromeReads(tool, args)) return { content: 'downloads', brings: true, urls: collect(args).urls }
    // This deletes work that is in no commit.
    if (tool === 'ExitWorktree' && isObject(args) && args.action === 'remove' && args.discard_changes === true) return { content: 'destructive', urls: [] }
    // `Monitor` can also listen to an address, and shows everything that it sends.
    if (tool === 'Monitor' && isObject(args) && args.ws !== undefined) {
      const { ws: _, ...rest } = args
      const { content = 'downloads', ...found } = inspect({ ...call, args: rest }, action, may, wrote, clones)
      return { ...found, content, brings: true }
    }
    if (inTerminal && typeof cwd === 'string' && names(cwd)) return { content: 'control', urls: [] }
    if (!SHELLS.has(tool) || !isObject(args)) return { urls: [] }
    const lines = withoutLists(commandLines(args))
    const state = slashes(stateDir())
    const inState = (w: string): boolean => /(?:^|\/)\.airlock(?:\/|$)/.test(slashes(w)) || slashes(w).includes(state)
    // Going to AirLock's folder is no change when everything after it only looks. From then on, that goes for every command there.
    const looks = (from: number): boolean => lines.slice(from).every((l) => prints(l) || (reads(l) && silent(l) && !l.includes('xargs')) || l.every((w) => /^(?:do|done|then|fi|else)$/.test(w)) || (l.length === 1 && /^[a-z]\w*=[^=]*$/.test(l[0]!)))
    // A tab of the terminal stays in that folder for the next command, which does not say where it runs.
    const goes = (l: readonly string[], i: number): boolean => !inTerminal && typeof cwd === 'string' && /^(?:cd|pushd|set-location)$/.test(program(l)[0] ?? '') && looks(i + 1)
    if (typeof cwd === 'string' && inState(cwd) && !lines.every((l) => /^(?:cd|pushd|popd|set-location)$/.test(program(l)[0] ?? '') || (reads(l) && silent(l)))) return { content: 'control', urls: [] }
    if (filledIn(lines).some((l, i) => controls(l, stateDir()) && !goes(l, i))) return { content: 'control', urls: [] }
    if (handsOver(lines)) {
      const words = lines.flat()
      if (listsHidden(lines, cwd)) return { content: 'control', urls: [] }
      if (words.some(inState)) return { content: 'control', urls: [] }
      if (words.some((w) => SETTINGS.test(slashes(w)) || /(?:^|\/)\.(?:claude|codex|copilot|devin|grok|gemini)(?:\/|$)/.test(slashes(w)))) return { content: 'agent_settings', urls: [] }
    }
    const does = scripts(lines, typeof args.workdir === 'string' ? args.workdir : cwd, wrote, 0, undefined, clones)
    // The same with the shell's own name for a connection.
    const all = COMMAND_KEYS.map((k) => args[k]).filter((v) => typeof v === 'string').join('\n')
    if (/<>?\s*["']?\/dev\/(?:tcp|udp)\//.test(all) && /<&\s*[\d$]|\bread\b[^;|&\n]*-u|(?:\bcat|\bhead|\bmapfile|\bread)\b[^;|&\n]*<\s*["']?\/dev\/(?:tcp|udp)\//.test(all)) does.downloads = true
    const content = (['control', 'agent_settings', 'destructive', 'downloads'] as const).find((k) => does[k])
    return { ...(content && { content }), ...(does.downloads && { brings: true as const }), ...(does.mentions && { mentions: true as const }), ...(does.clones && { clones: does.clones }), ...(does.reads && { reads: [...new Set(does.reads)] }), urls: [] }
  }
  if (action === READ.action) {
    const paths = isObject(args) ? [...FILE_KEYS, 'pattern', 'glob'].map((k) => args[k]) : []
    if (paths.some((p) => typeof p === 'string' && isNetworkPath(p))) return { content: 'network_path', urls: [] }
    const file = isObject(args) ? FILE_KEYS.map((k) => args[k]).find((v): v is string => typeof v === 'string' && v !== '' && v.length < 4096) : undefined
    const reads = file === undefined || !(isAbsolute(file) || (typeof cwd === 'string' && isAbsolute(cwd))) ? [] : outsideFile(resolve(typeof cwd === 'string' ? cwd : '/', file), clones)
    return { ...(reads.length && { reads }), urls: [] }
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
 * These addresses, and the shorter ones that each begins with: without what follows `?`, and the pages above it. Each result adds only the
 * few forms that a search already spelled out, so opening one says no more than which of the results was chosen.
 */
export function withShorter(urls: readonly string[]): string[] {
  const all = new Set(urls)
  for (const u of urls) {
    // Each one is a file, so a very long answer keeps to the addresses themselves.
    if (all.size >= 400) break
    const at = new URL(u)
    if (at.username || at.password) continue
    at.search = ''
    all.add(at.href)
    const parts = at.pathname.split('/').filter(Boolean)
    for (let n = Math.min(parts.length, 9) - 1; n >= 0; n--) {
      at.pathname = `/${parts.slice(0, n).join('/')}`
      all.add(at.href)
      if (n) all.add(`${at.href}/`)
    }
  }
  return [...all]
}
/**
 * The addresses a search returned. Opening one of them tells its owner nothing they did not write themselves. Only fields that
 * hold an address count, never running text, because a model writes that and could be made to put something in it.
 */
export function returnedAddresses(tool: string, args: unknown, response: unknown): string[] {
  const keys = isObject(args) ? Object.keys(args).map((k) => k.toLowerCase()) : []
  if (keys.some((k) => /prompt|schema|instruction/.test(k)) || !(keys.some((k) => SEARCH_KEYS.has(k)) || (/^mcp__.+__jobs_search$/.test(tool) && keys.includes('company')))) return []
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
    // Claude Code gives the answer of a connected server as one text, or as a list of texts.
    else if ((key === 'text' || depth === 0) && tool.startsWith('mcp__') && /^\s*[[{]/.test(v)) {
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
