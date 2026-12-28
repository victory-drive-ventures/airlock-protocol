// SPDX-License-Identifier: Apache-2.0
// Which shell commands can destroy work that is hard to get back. A person has to approve those, also in a clean session.
// Ordinary cleaning inside the project (`rm -rf dist`) is not one of them: a question nobody needs is a question nobody reads.
// It is a list, so a command that is not on it is not thereby safe.
import { existsSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { inside, program, realPath, script } from './inspect'

export interface Place {
  /** Where the command runs; undefined when the app did not say. */
  readonly folder?: string
  /** Variables set earlier in the same command line. */
  readonly vars: ReadonlyMap<string, string>
}

const TEMP = /^(?:\$\{?(?:TMPDIR|TEMP|TMP|RUNNER_TEMP)\}?|\$env:TE?MP|%TE?MP%)(?=[\\/]|$)/i
const HOME = /^(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%)(?=[\\/]|$)/i

/** The top folder of the repository, or else the folder itself. */
function projectOf(folder: string): string {
  for (let d = folder; ; d = dirname(d)) {
    if (existsSync(join(d, '.git'))) return d
    if (dirname(d) === d) return folder
  }
}

/** Git Bash writes `/c/folder` for `C:\folder`. */
const windows = (t: string): string => (process.platform === 'win32' ? t.replace(/^\/([a-z])(?=\/|$)/i, '$1:/') : t)
/** Something in a folder for temporary files, and not that folder itself. An agent often runs with a TEMP of its own inside the real one. */
const isTemp = (path: string): boolean =>
  [tmpdir(), '/tmp', '/var/tmp', ...(process.platform === 'win32' ? [join(homedir(), 'AppData/Local/Temp')] : [])].map((d) => realPath(resolve(d))).some((d) => inside(d, path) && relative(d, realPath(path)) !== '')

/** Where a target is: the whole project (or more), somewhere else on the computer, or an ordinary part of the project. */
function reach(target: string, { folder, vars }: Place): 'whole' | 'elsewhere' | 'part' {
  let t = target.replace(/\$\{?([A-Za-z_]\w*)\}?/g, (all, name: string) => vars.get(name) ?? all)
  if (TEMP.test(t)) return 'part'
  t = t.replace(HOME, () => homedir())
  // Set in this same command line, but to something only the shell knows, such as $(mktemp -d).
  if (/\$/.test(t) && [...vars.values()].some((v) => v.includes('$') && t.startsWith(v))) return 'part'
  // A name in the folder for temporary files that is only known later, such as "$TMPDIR/run-$n".
  const known = /^([^$%*]*[\\/])[^\\/]*[$%]/.exec(t)?.[1]
  if (known && !t.includes('..') && isTemp(resolve(folder ?? '/', windows(known)))) return 'part'
  // Any other variable may be empty, which turns "$DIR/" into "/".
  if (/\$|%\w+%/.test(t)) return 'elsewhere'
  t = t.replace(/[\\/]*\*[^\\/]*$/, (m) => (/^[\\/]/.test(m) ? '/' : '')) || '.'
  if (/(?:^|[\\/])\.git[\\/]?$/.test(t)) return 'whole'
  if (folder === undefined && isAbsolute(windows(t)) && isTemp(resolve(windows(t)))) return 'part'
  if (folder === undefined) return /^(?:\.{1,2}[\\/]?)+$/.test(t) ? 'whole' : /^(?:[\\/]|[a-z]:)/i.test(t) || t.includes('..') ? 'elsewhere' : 'part'
  // Linux on Windows can start Windows programs, and there a drive is not a folder of the project.
  if (process.platform !== 'win32' && /^[a-z]:(?:[\\/]|$)/i.test(t)) return 'elsewhere'
  const path = resolve(folder, windows(t))
  const root = projectOf(folder)
  if (inside(path, root)) return inside(root, path) ? 'whole' : 'elsewhere'
  if (inside(root, path)) return 'part'
  return /^\/(?:var\/)?tmp\/./.test(t) || isTemp(path) ? 'part' : 'elsewhere'
}

/** A file that is there for its data. Emptying another file is how many scripts start a log or a report. */
const DATA = /\.(?:db3?|sqlite3?|mdb|accdb|duckdb|sql|dump|bak|rdb|parquet|kdbx)$/i
const dataFile = (w: string): boolean => DATA.test(w) && !/^\/(?:var\/)?tmp\/./.test(w) && !TEMP.test(w)
/** What only makes an empty output: `: > file`, `true > file`, `> file`, `cat /dev/null > file`, `echo -n > file`. */
const SILENT = /^(?::|true|(?:cat|type) \/dev\/null|echo -n|printf)?$/
/** Whether the command empties a data file by writing nothing over it. `line`: every word, also before the program's name. */
export function emptiesData(line: readonly string[]): boolean {
  const all = line.join(' ')
  const to = /^(.*?)\s*(?<![>\d&])[1]?>\|?\s*([^\s>&]+)$/.exec(all)
  if (to && SILENT.test(to[1]!.trim())) return dataFile(to[2]!)
  const [name, ...rest] = program(line)
  if (name === 'cp' || name === 'install') return rest.filter((w) => !w.startsWith('-'))[0] === '/dev/null' && dataFile(rest.at(-1)!)
  return name === 'dd' && rest.includes('if=/dev/null') && rest.some((w) => w.startsWith('of=') && dataFile(w.slice(3)))
}

/** Folders that a program on the command line deletes with everything in them. Only a name that is written out can be judged. */
const DELETES = /\b(?:rmtree|rm_rf|rm_r|remove_dir_all|rmSync|rmdirSync|rimraf(?:\.sync)?|remove_tree)\s*\(?\s*(?:os\.path\.expanduser\s*\(\s*)?r?(["'`])(.+?)\1([^;\n]*)/g
function deletes(code: string): string[] {
  return [...code.matchAll(DELETES)].filter(([all, , , after]) => !/^(?:rmSync|rmdirSync)/.test(all) || /recursive/.test(after!)).map((m) => m[2]!)
}

const DISK = /^(?:mkfs(?:\..+)?|wipefs|shred|diskpart|format-volume|clear-disk|initialize-disk|dropdb)$/
const SQL = /^(?:psql|mysql|mariadb|sqlite3|sqlcmd|duckdb|bq|clickhouse-client)$/
const DROPS = /\bdrop\s+(?:table|database|schema)\b|\btruncate\s+(?:table\s+)?[\w."`]+|\bdelete\s+from\s+[\w."`[\]]+\s*(?:;|$)/i

/** Drops a database or a collection, or deletes every document. */
const MONGO = /\bdropDatabase\s*\(|\.drop\s*\(\s*\)|\.(?:deleteMany|remove)\s*\(\s*\{\s*\}/

/** What the SQL files say that a database program is given, without their comments. */
function sqlFiles(rest: readonly string[], { folder }: Place): string[] {
  if (folder === undefined) return []
  const files = rest.flatMap((w, i) => (/^(?:-f|--file|<|-i)$/.test(w) ? [rest[i + 1] ?? ''] : (/^(?:--file=|-f|<)(.+)$/.exec(w) ?? /^(?:\.read|\\i|source)\s+(\S+)$/.exec(w))?.[1] ?? []))
  return files.filter(Boolean).map((f) => (script(resolve(folder, f)) ?? '').replace(/--.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, ' '))
}

/** `words`: the program's name, without its folder, and its arguments. */
export function destructive(words: readonly string[], place: Place): boolean {
  let [name = '', ...rest] = words
  if (/^(?:npx|bunx)$/.test(name)) {
    const at = rest.findIndex((w) => !w.startsWith('-'))
    if (at === -1) return false
    ;[name = '', ...rest] = rest.slice(at)
  }
  if (rest.some((w) => /^(?:--help|--dry-run(?:=.*)?|-whatif|--version)$/i.test(w))) return false
  const has = (...flags: string[]): boolean => rest.some((w) => flags.includes(w))
  /** Of these PowerShell options only -Recurse takes a folder with what is in it. */
  const named = (w: string): boolean => /^-(?:force|confirm(?::.*)?|erroraction|ea|literalpath|path|verbose|include|exclude|filter)$/i.test(w)
  const short = (letter: string): boolean => rest.some((w) => new RegExp(`^-[a-zA-Z]*${letter}`).test(w))
  const plain = rest.filter((w) => !w.startsWith('-'))
  const wide = (targets: readonly string[]): boolean => targets.some((t) => reach(t, place) !== 'part')

  if (/^(?:rm|remove-item|ri|rd|rmdir|del|erase)$/.test(name)) {
    const all = (/^(?:remove-item|ri)$/.test(name) ? rest.some((w) => /^-r(?:e(?:c\w*)?)?(?::.*)?$/i.test(w)) : rest.some((w) => !named(w) && /^-[a-zA-Z]*[rR]/.test(w))) || has('--recursive') || rest.some((w) => /^(?:-rec\w*|\/s)$/i.test(w))
    return all && wide(plain.filter((w) => !/^\/[a-z]$/i.test(w)))
  }
  if (name === 'find') {
    if (!has('-delete') && !/-(?:exec|execdir|ok)\s+(?:\S*\/)?rm\b/.test(rest.join(' '))) return false
    const first = rest.findIndex((w) => w.startsWith('-'))
    const filtered = rest.some((w) => /^-(?:i?name|i?path|i?regex)$/.test(w))
    return (first > 0 ? rest.slice(0, first) : ['.']).some((t) => reach(t, place) === 'elsewhere' || (!filtered && reach(t, place) === 'whole'))
  }
  if (DISK.test(name)) return true
  if (/^(?:python\d?(?:\.\d+)?|py|node|deno|bun|ruby|perl)$/.test(name)) return wide(rest.filter((w) => /[\s(]/.test(w)).flatMap(deletes))
  if (name === 'dd') return rest.some((w) => /^of=\/dev\/(?!null$|zero$|stdout$)/.test(w))
  if (name === 'truncate') {
    const zero = rest.some((w, i) => /^(?:-s0|--size=0)$/.test(w) || (/^(?:-s|--size)$/.test(w) && rest[i + 1] === '0'))
    return zero && plain.some((w) => w !== '0' && !/\.log$/i.test(w) && !/^\/(?:var\/)?tmp\/./.test(w) && !TEMP.test(w))
  }
  // Only on another computer. On this one it is how many builds copy their files.
  if (name === 'rsync') return rest.some((w) => /^--del(?:ete.*)?$/.test(w)) && /^(?:rsync:\/\/|[\w.@-]{2,}:)/.test(plain.at(-1) ?? '')
  if (/^(?:npm|pnpm|yarn|bun|cargo)$/.test(name) && plain.find((w) => w !== 'npm') === 'publish') return true
  if ((name === 'twine' && plain[0] === 'upload') || (name === 'gem' && plain[0] === 'push')) return true
  if (name === 'git') {
    let at = 0
    while (at < rest.length && rest[at]!.startsWith('-')) at += /^-[Cc]$/.test(rest[at]!) ? 2 : 1
    const [verb = '', ...more] = rest.slice(at)
    const flag = (r: RegExp): boolean => more.some((w) => r.test(w))
    if (verb === 'push') return flag(/^(?:--force|--mirror|--delete|-[a-z]*[fd][a-z]*|[+:].+)$/)
    if (verb === 'reset') return flag(/^--hard$/)
    if (verb === 'clean') return flag(/^(?:--force|-[a-zA-Z]*f[a-zA-Z]*)$/) && !flag(/^-[a-zA-Z]*n[a-zA-Z]*$/)
    if (verb === 'checkout') return flag(/^(?:\.|:\/)$/) || flag(/^(?:-f|--force)$/)
    if (verb === 'restore') return flag(/^(?:\.|:\/)$/) && (!flag(/^(?:--staged|-S)$/) || flag(/^(?:--worktree|-W)$/))
    if (verb === 'stash') return /^(?:drop|clear)$/.test(more[0] ?? '')
    return /^filter-(?:branch|repo)$/.test(verb) || (verb === 'reflog' && more[0] === 'expire')
  }
  const said = plain.join(' ')
  if (/^(?:terraform|tofu|terragrunt)$/.test(name)) return /\bdestroy\b/.test(said) || has('-destroy', '--destroy')
  if (name === 'pulumi') return /^(?:destroy|down)\b/.test(said)
  if (name === 'kubectl' || name === 'oc') return plain.includes('delete') || plain[0] === 'drain' || (plain.includes('scale') && rest.some((w, i) => w === '--replicas=0' || (w === '--replicas' && rest[i + 1] === '0')))
  if (name === 'helm') return /\b(?:uninstall|delete)\b/.test(said)
  if (/^(?:docker|podman)$/.test(name)) return /^(?:system prune|volume (?:rm|prune))\b/.test(said) || (plain.includes('down') && has('-v', '--volumes'))
  if (name === 'docker-compose') return plain.includes('down') && has('-v', '--volumes')
  if (name === 'aws') return plain.some((w) => /^(?:delete|terminate)-/.test(w)) || (/\bs3 rm\b/.test(said) && has('--recursive')) || /\bs3 rb\b/.test(said) || (/\bs3 sync\b/.test(said) && has('--delete') && /^s3:/.test(plain[plain.indexOf('sync') + 2] ?? ''))
  if (name === 'gsutil') return (plain.includes('rsync') && short('d')) || (plain.includes('rm') && short('[rR]'))
  if (name === 'gcloud' || name === 'az') return plain.some((w) => /^(?:delete|purge)$/.test(w))
  if (name === 'gh') return /^(?:repo|release) delete\b/.test(said) || (plain[0] === 'api' && /(?:-X|--method)[ =]?DELETE\b/i.test(rest.join(' ')))
  if (name === 'npm') return plain[0] === 'unpublish'
  if (name === 'redis-cli') return /\bflush(?:all|db)\b/i.test(said)
  if (name === 'prisma') return /^migrate reset\b/.test(said)
  if (/^(?:rails|rake)$/.test(name)) return /\bdb:(?:drop|reset)\b/.test(said)
  if (name === 'heroku') return /^(?:pg:reset|apps:destroy|addons:destroy|domains:clear)\b/.test(said)
  if (/^mongo(?:sh)?$/.test(name)) return MONGO.test(rest.join(' '))
  return SQL.test(name) && [...rest, ...sqlFiles(rest, place)].some((w) => DROPS.test(w))
}
