// SPDX-License-Identifier: Apache-2.0
// Was a local file written by someone else? A trial that only records: it never changes a decision. AirLock treats every local
// read as trusted, although a README in a freshly cloned repository can carry instructions just like a web page.
import { existsSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve, sep } from 'node:path'
import { repoOf } from './coverage'

const READERS = new Set('Read NotebookRead read view read_file view_file notebook_read'.split(' '))
const PATH_KEYS = ['file_path', 'path', 'filePath', 'target_file', 'notebook_path', 'AbsolutePath']
const PACKAGES = /[\\/](?:node_modules|site-packages|\.venv|vendor|\.cargo[\\/]registry)[\\/]/i
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

/** The file a reading tool opens, or undefined when this is not one or does not say. */
export function readPath(tool: string, args: unknown, cwd: unknown): string | undefined {
  if (!READERS.has(tool) || !isObject(args)) return
  const path = PATH_KEYS.map((k) => args[k]).find((v): v is string => typeof v === 'string' && v !== '')
  if (path === undefined || path.length > 4096) return
  return isAbsolute(path) ? resolve(path) : typeof cwd === 'string' && isAbsolute(cwd) ? resolve(cwd, path) : undefined
}

/** Installed packages, the Downloads folder, and repositories that were cloned and in which nobody has committed on this computer. */
export function fromOutside(file: string): boolean {
  // A network path could make this wait, and Git's own log is not needed for one.
  if (/^[\\/]{2}/.test(file)) return false
  if (PACKAGES.test(file) || file.startsWith(join(homedir(), 'Downloads') + sep)) return true
  for (let dir = dirname(file), depth = 0; depth < 64; depth++) {
    if (existsSync(join(dir, '.git'))) return onlyCloned(join(dir, '.git'))
    if (dirname(dir) === dir) return false
    dir = dirname(dir)
  }
  return false
}

/** The text that comes with an installed package, such as its README. Its code and its types are read all the time, and stay trusted. */
export const docOfPackage = (file: string): boolean => PACKAGES.test(file) && /(?:\.(?:md|mdx|markdown|txt|rst)|[\\/](?:readme|changelog)[^\\/]*)$/i.test(file)

const REMOTE = /^(?:(?:https?|ssh|git):\/\/(?:[^@/\s]*@)?([^/:\s]+)(?::\d+)?\/|(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)+):)(\S+)$/i
/** The site, the owner and the name in the address of a repository. Undefined for a folder on this computer. */
function remoteOf(address: string): { host: string; owner: string; name: string } | undefined {
  const [, a, b, path] = REMOTE.exec(address) ?? []
  const host = (a ?? b)?.toLowerCase()
  if (!host || !path || /^(?:localhost|127\.)/.test(host)) return
  const parts = path.replace(/\/+$/, '').replace(/\.git$/i, '').split('/')
  return { host, owner: parts.slice(0, -1).join('/').toLowerCase(), name: parts.at(-1)! }
}
/**
 * What `git clone <address>` in this folder downloads from someone else. Undefined for a folder on this computer, and for another
 * repository of the same owner as the project itself: whoever writes there already writes the code the agent works on.
 */
export function clonedFrom(address: string, folder: string): { site: string; name: string } | undefined {
  const remote = remoteOf(address)
  if (!remote) return
  try {
    const at = repoOf(folder)
    const config = at && join(at.repo, 'config')
    const own = config && existsSync(config) ? [...readFileSync(config, 'utf8').matchAll(/^\s*url\s*=\s*(\S+)\s*$/gm)].map((m) => remoteOf(m[1]!)) : []
    if (remote.owner && own.some((o) => o?.host === remote.host && o.owner === remote.owner)) return
  } catch {
    /* then nobody knows whose it is */
  }
  return { site: `https://${remote.host}`, name: remote.name }
}

/** Git writes one line per change of HEAD to logs/HEAD: "clone: from ..." first, then "commit: ..." once someone commits here. */
function onlyCloned(git: string): boolean {
  const own = statSync(git).isDirectory() ? git : resolve(dirname(git), /^gitdir: (.+)$/m.exec(readFileSync(git, 'utf8'))?.[1]?.trim() ?? '.')
  // A linked worktree has a log of its own; the clone is recorded in the main one.
  const common = existsSync(join(own, 'commondir')) ? resolve(own, readFileSync(join(own, 'commondir'), 'utf8').trim()) : own
  const actions = [...new Set([common, own])].flatMap((d) => {
    const log = join(d, 'logs', 'HEAD')
    return existsSync(log) && statSync(log).size < 4_000_000 ? readFileSync(log, 'utf8').split('\n').map((l) => l.split('\t')[1] ?? '') : []
  })
  return actions.some((a) => a.startsWith('clone:')) && !actions.some((a) => /^commit\b/.test(a))
}
