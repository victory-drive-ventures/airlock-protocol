// SPDX-License-Identifier: Apache-2.0
// Which shell commands only read local files or Git's history, so that a session may still run them after outside content. Such
// a session can read files anyway. Everything here must be certain: a command that is not understood completely is not read-only,
// and is refused as before. Git needs more than a look at the command, because settings in a repository can make
// `git status` or `git diff` start a program.
import { existsSync, readdirSync, readFileSync, statSync, realpathSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { bashLines, elsewhere, reads, type Line } from './bashread'
import { gitAt } from './git'

/** Tools that start a new command. The ones that type into a running program are left out: nobody knows what reads the text there. */
const STARTS = new Set(['Bash', 'PowerShell', 'exec', 'bash', 'powershell', 'shell', 'run_command', 'run_terminal_command', 'exec_command'])
const COMMAND = ['command', 'cmd', 'CommandLine']
/** Anything else, such as another shell or variables to set, could change what the command does. */
const HARMLESS = new Set([...COMMAND, 'description', 'timeout', 'timeout_ms', 'workdir', 'yield_time_ms', 'max_output_tokens', 'WaitMsBeforeAsync', 'SafeToAutoRun', 'toolAction', 'toolSummary'])
const LONGEST = 2000

/** The words of each simple command, or undefined when Bash, zsh and PowerShell might not all read the text in the same way. */
export function plainLines(text: string): string[][] | undefined {
  if (text.length > LONGEST || !/^[ -~]*$/.test(text)) return
  const lines: string[][] = [[]]
  for (let i = 0; i < text.length; ) {
    const rest = text.slice(i)
    const line = lines.at(-1)!
    let m: RegExpExecArray | null
    if ((m = /^ +/.exec(rest))) i += m[0].length
    else if ((m = /^(?:&&|\|\||[;|])/.exec(rest))) {
      if (!line.length) return
      lines.push([])
      i += m[0].length
    } else if ((m = /^2>(?:&1|\/dev\/null)(?=[ ;|]|$)/.exec(rest)) && line.length) i += m[0].length
    // A quoted part ends its word, and holds nothing that a shell would replace, or that cmd.exe would see as a command.
    else if ((m = /^([\w./:@=+-]*)(?:"([^"'`$\\!]*)"|'([^"'`$\\!&|<>^]*)')(?=[ ;|]|$)/.exec(rest)) || (m = /^([\w./:@=+%~-]+)(?=[ ;|&]|$)/.exec(rest))) {
      const word = m[1]! + (m[2] ?? m[3] ?? '')
      // `~` and `=` at the start are replaced by a shell, and `@` and `--%` mean something else in PowerShell.
      if (/^[~=@]/.test(m[0]) || word === '--%' || (!line.length && m[0] !== word)) return
      line.push(word)
      i += m[0].length
    } else return
  }
  return lines.at(-1)!.length ? lines : undefined
}

const LONG = new Set(
  ('stat shortstat numstat name-only name-status summary oneline graph all decorate no-decorate format pretty abbrev abbrev-commit no-abbrev-commit no-color color no-ext-diff no-textconv cached staged patch no-patch ' +
    'unified word-diff merge-base max-count skip since until after before author committer grep follow reverse first-parent no-merges merges date relative diff-filter find-renames ignore-all-space ignore-space-change ' +
    'ignore-blank-lines porcelain short branch show-current untracked-files ignored left-right count topo-order date-order check exit-code quiet minimal patience histogram show-toplevel git-dir is-inside-work-tree abbrev-ref verify ' +
    'tags always dirty others modified deleted exclude-standard stage full-name numbered email max-parents min-parents ahead-behind').split(' '),
)
const SHORT = /^-(?:\d+|[pswbqzuMCmiEF]|n\d*|U\d+|[SGL].*|sb|sne?|s?ne?|uno|uall)$/
const LOOKS = new Set(['status', 'log', 'diff', 'show', 'blame', 'shortlog', 'rev-parse', 'ls-files', 'rev-list', 'describe'])
/** These change something when they are given a name, so only these exact forms count. */
const LISTS = /^(?:branch(?: (?:-a|-r|-v|-vv|-av|-avv|--all|--list|--show-current))*|remote(?: -v)?|stash list|tag(?: (?:-l|--list))?|worktree list|config(?: --get)? [A-Za-z][\w-]*(?:\.[\w-]+)+)$/
/** `git grep` can open what it finds in a program of its own, with `-O`. */
const GREP = /^-(?:[nIilcwvEFGPhHqo]+|[ABC]\d*|e)$/

/** Where the Git command looks, or undefined when it does more than look. */
function gitLooks(words: readonly string[], folder: string): string | undefined {
  let at = 0
  for (; at < words.length && words[at]!.startsWith('-'); at++) {
    if (words[at] === '--no-pager' || words[at] === '--no-optional-locks') continue
    const to = words[at] === '-C' ? go(folder, words[++at]) : undefined
    if (to === undefined) return
    folder = to
  }
  const [verb = '', ...args] = words.slice(at)
  if (LISTS.test([verb, ...args].join(' '))) return folder
  if (verb === 'grep') return args.every((w) => w === '--' || !w.startsWith('-') || GREP.test(w)) ? folder : undefined
  if (!LOOKS.has(verb)) return
  // Git also accepts the start of a long option, so an unknown one could be `--output`. What follows `--` is checked as well: in
  // `git blame -L -- --output=x`, the option takes the `--` as its value, and then Git writes the file.
  return args.every((w) => w === '--' || !w.startsWith('-') || SHORT.test(w) || (w.startsWith('--') && LONG.has(w.slice(2).split('=')[0]!))) ? folder : undefined
}

const READERS: Readonly<Record<string, RegExp>> = { pwd: /^$/, ls: /^-[alhrtS1dAFR]+$/, cat: /^-[nbAe]+$/, head: /^-(?:\d+|[nc]\d*|q)$/, tail: /^-(?:\d+|[nc]\d*|q)$/, wc: /^-[lwcm]+$/, grep: /^-(?:[nirlcwvEFHhoqsx]+|[ABCm]\d*|e)$/ }

function go(folder: string, to: string | undefined): string | undefined {
  if (!to || to.startsWith('-')) return
  const path = resolve(folder, process.platform === 'win32' ? to.replace(/^\/([a-z])(?=\/|$)/i, '$1:/') : to)
  try {
    return statSync(path).isDirectory() ? path : undefined
  } catch {
    return
  }
}

/** Settings that make Git start a program or open a connection. A person's own settings, outside the repository, may have them. */
const STARTS_PROGRAM = /^(?:core\.(?:pager|sshcommand|gitproxy|alternaterefscommand)|diff\.external|diff\..*\.?(?:command|textconv)|filter\..*(?:clean|smudge|process)|pager\..*|gpg\..*|extensions\.partialclone|remote\..*\.(?:promisor|partialclonefilter|vcs))$/
const SCOPES = new Set(['system', 'global', 'local', 'worktree', 'command'])

/** Whether nothing in this repository makes Git start a program while it only looks. */
function quiet(folder: string): boolean {
  const ask = (...args: string[]): string => gitAt(folder, args, 1500).toString('utf8')
  if (Object.keys(process.env).some((k) => /^GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|CONFIG.*)$/i.test(k))) return false
  const settings = ask('config', '--list', '--includes', '--show-scope', '--null').split('\0')
  for (let i = 0; i + 1 < settings.length; i += 2) {
    const scope = settings[i]!
    const [key = '', value] = settings[i + 1]!.split(/\n(.*)/s)
    if (!SCOPES.has(scope)) return false
    if (scope !== 'local' && scope !== 'worktree') continue
    if (STARTS_PROGRAM.test(key.toLowerCase()) || (key.toLowerCase() === 'core.fsmonitor' && !/^(?:true|false)$/.test(value ?? 'true'))) return false
  }
  const hooks = resolve(folder, ask('rev-parse', '--git-path', 'hooks').trim())
  if (existsSync(hooks) && readdirSync(hooks).some((f) => /^post-index-change(?:\.|$)/i.test(f))) return false
  // Git looks into the repositories of submodules too, and each has settings of its own.
  const top = ask('rev-parse', '--is-inside-work-tree').trim() === 'true' ? ask('rev-parse', '--show-toplevel').trim() : folder
  return !/(?:^|\0)160000 /.test(gitAt(top, ['ls-files', '--stage', '-z'], 1500).toString('utf8'))
}

const SCRIPTS = /^(?:test|lint|typecheck|type-check|check|verify|e2e|build)(?::[\w-]+)*$/
/** One of these names says that the script does more than check, such as `lint:fix` or `test:deploy`. */
const MORE = /(?:^|[:_-])(?:fix|write|update|publish|deploy|release|push|upload|prod|live|clean|reset|seed|migrat|watch|install|sync|snapshot|sign|send|remote|cloud)/i
const TEST_FILE = /^(?!-)(?!.*(?:^|\/)(?:\.\.|node_modules|vendor)(?:\/|$))[\w@./-]*(?:[._-](?:test|spec)\.|(?:^|\/)test_)[\w.-]+$/
/** Whether Git knows this file or folder as a part of the project. */
const tracked = (folder: string, path: string): boolean => gitAt(folder, ['-c', 'core.fsmonitor=false', 'ls-files', '-z', '--', `:(literal)${path}`], 1500).length > 0
const testFiles = (words: readonly string[], folder: string): boolean => words.every((w) => TEST_FILE.test(w) && tracked(folder, w))
/** Whether this folder is a part of the same project: in the same repository, with a file there that Git knows and that says what its checks are. */
function sameProject(folder: string, from: string): boolean {
  if (realpathSync.native(folder) === realpathSync.native(from)) return true
  if (/[\\/](?:node_modules|vendor|third_party|\.git)(?:[\\/]|$)/i.test(realpathSync.native(folder))) return false
  const top = (at: string): string => gitAt(at, ['rev-parse', '--show-toplevel'], 1500).toString('utf8').trim()
  return top(folder) !== '' && top(folder) === top(from) && ['package.json', 'Cargo.toml', 'go.mod', 'pyproject.toml'].some((f) => existsSync(join(folder, f)) && tracked(folder, f))
}
/**
 * A test, a lint, a type check or a build that the project itself defines, with nothing added that could choose other code. The caller has
 * to know that nothing from outside can have reached the project's files: then outside content can only choose that they run.
 */
function projectCheck([name = '', ...rest]: readonly string[], folder: string): boolean {
  const words = rest.filter((w) => !/^(?:-s|--silent)$/.test(w))
  const line = words.join(' ')
  if (/^(?:npm|pnpm|yarn)$/.test(name)) {
    const script = words.length === 1 && words[0] === 'test' ? 'test' : words.length === 2 && words[0] === 'run' ? words[1]! : ''
    const scripts = (JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8')) as { scripts?: Record<string, unknown> }).scripts ?? {}
    return SCRIPTS.test(script) && !MORE.test(script) && Object.hasOwn(scripts, script)
  }
  // npx downloads what is not installed.
  if (name === 'npx') {
    if (!words[0] || !/^[a-z]+$/.test(words[0]) || !existsSync(join(folder, 'node_modules/.bin', words[0]))) return false
    if (/^(?:tsc (?:--noEmit|-b|--build)|eslint \.|oxlint|prettier --check \.)$/.test(line)) return true
    const runs = /^(?:vitest run|jest|playwright test)(?= |$)/.exec(line)?.[0]
    return runs !== undefined && testFiles(words.slice(runs.split(' ').length).filter((w) => !/^--reporter=(?:dot|line|list|verbose|default)$/.test(w)), folder)
  }
  if (name === 'cargo') return /^(?:test|check|clippy|build)$/.test(words[0] ?? '') && words.slice(1).every((w) => /^(?:-q|--(?:quiet|workspace|all|all-targets|all-features|release|locked|offline))$/.test(w))
  if (name === 'opa') return words.length === 2 && words[0] === 'test' && /^(?!-)(?!.*\.\.)[\w./-]+$/.test(words[1]!) && tracked(folder, words[1]!)
  if (name === 'go') return /^(?:test|vet|build) \.\/\.\.\.$/.test(line)
  return name === 'pytest' && testFiles(words.filter((w) => !/^-(?:q|x|v)$/.test(w)), folder)
}

/**
 * Whether the call only reads local files or Git's history, and starts nothing else. With `checks`, it may also run the project's own checks.
 * `bash` is for a tool that is certain to be Bash or zsh.
 */
export function readOnly({ tool, args, cwd, bash }: { tool: string; args: unknown; cwd?: unknown; bash?: boolean | undefined }, checks = false): boolean {
  try {
    if (!STARTS.has(tool) || args === null || typeof args !== 'object' || Object.keys(args).some((k) => !HARMLESS.has(k))) return false
    const given = args as Record<string, unknown>
    const text = COMMAND.map((k) => given[k]).filter((v) => v !== undefined)
    const from = given.workdir ?? cwd
    if (text.length !== 1 || typeof text[0] !== 'string' || typeof from !== 'string' || !isAbsolute(from)) return false
    const certain = bash === true && tool === 'Bash'
    const lines: readonly Line[] | undefined = certain ? bashLines(text[0].trim()) : plainLines(text[0].trim())?.map((words) => ({ words: words.map((w) => ({ text: w, glob: false, quoted: false })), after: '', before: '' }))
    if (!lines) return false
    // Where the command may be by now. After `x && cd y`, that is either folder.
    let folders = [from]
    let sure = true
    const looked = new Set<string>()
    for (const { words: said, after, before } of lines) {
      // Many tools only print less with it, and it cannot name other code.
      const ci = checks && certain && said.length > 1 && !said[0]!.quoted && /^CI=(?:1|true)$/.test(said[0]!.text)
      const words = ci ? said.slice(1) : said
      const [first, ...others] = words
      const name = first!.text
      const rest = others.map((w) => w.text)
      if (certain && (first!.quoted || first!.glob || !/^\w+$/.test(name))) return false
      if (after === ';') sure = true
      if (elsewhere(certain ? name : '', others)) return false
      if (name === 'cd') {
        if (rest.length !== 1 || others[0]!.glob) return false
        const to = folders.map((f) => go(f, rest[0]))
        if (to.includes(undefined)) return false
        folders = [...new Set([...(!sure || after === '|' || before === '|' ? folders : []), ...(to as string[])])]
      } else if (name === 'git') {
        for (const f of folders) {
          const at = gitLooks(rest, f)
          if (at === undefined) return false
          looked.add(at)
        }
      } else if (checks && folders.length === 1 && !others.some((w) => w.glob) && projectCheck([name, ...rest], folders[0]!) && sameProject(folders[0]!, from)) {
        // Judged above.
      } else if (certain) {
        if (!reads(name, others)) return false
      } else {
        const flags = Object.hasOwn(READERS, name) ? READERS[name]! : undefined
        if (!flags || !rest.every((w) => !w.startsWith('-') || flags.test(w))) return false
      }
      // Only `;` starts afresh. After anything else, what comes next may not run.
      if (before !== ';' && !((before === '&&' || !certain) && name === 'cd' && sure)) sure = false
      // cmd.exe looks for a program in the current folder first.
      if (folders.some((folder) => ['', '.exe', '.com', '.cmd', '.bat', '.ps1'].some((end) => existsSync(join(folder, `${name}${end}`)) && statSync(join(folder, `${name}${end}`)).isFile()))) return false
    }
    return [...looked].every(quiet)
  } catch {
    return false
  }
}
