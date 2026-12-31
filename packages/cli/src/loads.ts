// SPDX-License-Identifier: Apache-2.0
// Which files a command takes in without being a script itself: the patch that `git apply` is given, the tests that a program for tests
// finds, the modules that `python -c "import x"` loads, and the names that `ls -A | xargs` hands over. Like inspect.ts it only reads.
import { readdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, isAbsolute, join, resolve } from 'node:path'
import { inside, program } from './inspect'
import { stateDir } from './state'

type Line = readonly string[]

/** What `git apply`, `git am` or `patch` is given: files, a here-document, or what the command before it prints. */
export function patches(line: Line, before: Line | undefined, typed: (line: Line) => string | undefined, read: (file: string) => string | undefined): string[] {
  const [name = '', ...rest] = program(line)
  if (name !== 'patch' && !(name === 'git' && rest.some((w) => /^(?:apply|am)$/.test(w)))) return []
  if (rest.some((w) => /^--(?:check|stat|numstat|summary|dry-run)$/.test(w))) return []
  const files = rest.map((w) => w.replace(/^(?:<|--input=|-i(?=.))/, '')).filter((w) => w !== '' && !w.startsWith('-'))
  const [from = '', ...given] = before ? program(before) : []
  if (from === 'cat') files.push(...given)
  const said = from === 'echo' || from === 'printf' ? given.join(' ').replace(/\\n/g, '\n') : undefined
  return [typed(line), before && typed(before), said, ...files.map(read)].filter((t): t is string => t !== undefined && /^(?:\+\+\+|---|\*\*\*|diff --git|rename to) /m.test(t))
}
/** Every file that this patch can write. How many folders at the start of a name are left out depends on an option. */
export function patchedFiles(line: Line, text: string, folder: string): string[] {
  const rest = program(line).slice(1)
  const into = rest.map((w, i) => /^--directory=(.+)$/.exec(w)?.[1] ?? (/^(?:-d|--directory)$/.test(rest[i - 1] ?? '') ? w : undefined)).find(Boolean) ?? '.'
  const named = [...text.matchAll(/^(?:\+\+\+|---|\*\*\*|rename (?:to|from)|copy to) "?([^\t\n\r"]+)|^diff --git (\S+) (\S+)/gm)].flatMap((m) => [m[1], m[2], m[3]]).filter((f): f is string => f !== undefined && f !== '/dev/null')
  return [...new Set(named)].slice(0, 2000).flatMap((f) => {
    const parts = f.trim().split('/')
    return [0, 1, 2, 3].filter((n) => n < parts.length).map((n) => resolve(folder, into, parts.slice(n).join('/')))
  })
}

/** The files that a program for tests runs: those that it is given, and those with a name for tests in this folder. */
export function testFiles(line: Line, folder: string): string[] {
  let [name = '', ...rest] = program(line)
  if (/^(?:npx|bunx)$/.test(name)) [name = '', ...rest] = rest.slice(Math.max(0, rest.findIndex((w) => !w.startsWith('-'))))
  const python = /^(?:pytest|py\.test)$/.test(name) || (/^py(?:thon[\d.]*)?$/.test(name) && rest.some((w, i) => rest[i - 1] === '-m' && /^(?:unittest|pytest)$/.test(w)))
  const js = /^(?:vitest|jest|mocha|ava)$/.test(name) || (name === 'node' && rest.includes('--test')) || (/^(?:bun|deno)$/.test(name) && rest[0] === 'test')
  if (!python && !js) return []
  const like = python ? /^(?:test.*|.*_test|conftest)\.py$/ : /(?:[.\-_]|^)(?:test|spec)(?:-.*)?\.[cm]?[jt]sx?$/
  const found = rest.filter((w) => /\.(?:py|[cm]?[jt]sx?)$/.test(w) && !w.startsWith('-')).map((w) => resolve(folder, w))
  const folders = [folder]
  for (let i = 0; i < folders.length && folders.length < 300 && found.length < 200; i++) {
    try {
      for (const f of readdirSync(folders[i]!, { withFileTypes: true })) {
        if (f.isDirectory() && !/^(?:node_modules|\..*|venv|dist|build)$/.test(f.name)) folders.push(join(folders[i]!, f.name))
        else if (f.isFile() && like.test(f.name)) found.push(join(folders[i]!, f.name))
      }
    } catch {
      /* not a folder that can be read */
    }
  }
  return found
}

/** The programs in this folder that one on the command line loads, `python -c "import x"`: for each, what runs it and the files it can be. */
export function imported(line: Line): { by: string; files: string[] }[] {
  const [name = '', ...rest] = program(line)
  if (/^py(?:thon[\d.]*)?$/.test(name)) {
    const code = rest.find((_, i) => rest[i - 1] === '-c') ?? ''
    const names = [...code.matchAll(/(?:^|[;\n:])\s*(?:import\s+([\w., ]+)|from\s+([\w.]+)\s+import)|\b(?:__import__|import_module|run_module)\s*\(\s*["']([\w.]+)["']/g)].flatMap((m) => (m[1] ?? m[2] ?? m[3])!.split(',').map((n) => n.trim().split(/\s/)[0]!))
    names.push(...rest.filter((_, i) => rest[i - 1] === '-m'))
    const paths = [...code.matchAll(/\brun_path\s*\(\s*["']([^"'\n]+)["']/g)].map((m) => [m[1]!])
    return [...paths, ...names.filter((n) => /^\w/.test(n)).slice(0, 20).map((n) => n.replace(/\./g, '/')).map((n) => [`${n}.py`, `${n}/__main__.py`, `${n}/__init__.py`])].map((files) => ({ by: 'python3', files }))
  }
  if (!/^(?:node|bun|deno|tsx|ts-node)$/.test(name)) return []
  const loaded = rest.flatMap((w, i) => (/^(?:-r|--require|--import|--loader|--experimental-loader)$/.test(rest[i - 1] ?? '') ? [w] : (/^--(?:require|import|loader|experimental-loader)=(.+)$/.exec(w)?.[1] ?? [])))
  const code = rest.find((_, i) => /^(?:-[ep]|-pe|--eval|--print)$/.test(rest[i - 1] ?? '')) ?? ''
  loaded.push(...[...code.matchAll(/\b(?:require|import)\s*\(\s*["'`]([^"'`\n]+)["'`]|\b(?:from|import)\s*["']([^"'\n]+)["']/g)].map((m) => (m[1] ?? m[2])!))
  return loaded.filter((n) => /^\.{1,2}[\\/]/.test(n)).slice(0, 20).map((n) => ({ by: 'node', files: [n, `${n}.js`, `${n}.cjs`, `${n}.mjs`, `${n}/index.js`] }))
}

/** Whether these commands list all that is in the folder around AirLock's own, also what is hidden: `cd ~ && ls -A | ...`. */
export function listsHidden(lines: readonly Line[], cwd: unknown): boolean {
  let at = typeof cwd === 'string' && isAbsolute(cwd) ? cwd : undefined
  const path = (w: string): string | undefined => {
    const to = w.replace(/^(?:~|\$HOME|\$\{HOME\})(?=[\\/]|$)/, () => homedir())
    return /[$*?]/.test(to) || (at === undefined && !isAbsolute(to)) ? undefined : resolve(at ?? '/', to)
  }
  const own = basename(stateDir())
  const means = (pattern: string): boolean => new RegExp(`^${pattern.replace(/[.+^{}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, 'i').test(own)
  for (const l of lines) {
    const [name = '', ...rest] = program(l)
    const plain = rest.filter((w) => !w.startsWith('-') && !/^\d?>/.test(w))
    if (/^(?:cd|pushd|set-location)$/.test(name)) {
      at = path(plain[0] ?? '~')
      continue
    }
    if (name !== 'ls' && name !== 'find') continue
    const first = rest.findIndex((w) => /^[-!(]/.test(w))
    const places = (name === 'find' ? rest.slice(0, first === -1 ? undefined : first) : plain).map(path)
    if (!places.length) places.push(at)
    if (!places.some((p) => p !== undefined && inside(p, stateDir()))) continue
    if (name === 'ls' && rest.some((w) => /^(?:-[a-zA-Z]*[aA]|--(?:almost-)?all)/.test(w))) return true
    const looked = rest.filter((_, i) => /^-i?name$/.test(rest[i - 1] ?? ''))
    // A pattern such as `*.log` does not mean this folder.
    if (name === 'find' && (!looked.length || looked.some(means))) return true
  }
  return false
}
