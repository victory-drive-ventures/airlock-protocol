// SPDX-License-Identifier: Apache-2.0
// Starts Git and ssh-keygen.
import { spawnSync } from 'node:child_process'
import { accessSync, constants, statSync } from 'node:fs'
import { delimiter, isAbsolute, join } from 'node:path'

/** An absolute path from PATH only: Windows would otherwise look in the repository first, where anyone can put a git.exe. */
export function program(name: string): string {
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    if (!isAbsolute(dir)) continue
    const file = join(dir, process.platform === 'win32' ? `${name}.exe` : name)
    try {
      accessSync(file, constants.X_OK)
      if (statSync(file).isFile()) return file
    } catch {
      /* not here */
    }
  }
  throw new Error(`"${name}" was not found`)
}

/** Git in one working folder, whatever repository the environment names. It changes nothing, waits for no lock and starts no file monitor. */
export function gitAt(top: string, args: readonly string[], timeout: number, input = ''): Buffer {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|PREFIX|NAMESPACE|OBJECT_DIRECTORY)$/i.test(k)))
  const r = spawnSync(program('git'), ['--no-optional-locks', '-c', 'core.fsmonitor=false', '-C', top, ...args], { input, env: { ...env, GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0' }, timeout, windowsHide: true, maxBuffer: 256 * 1024 * 1024 })
  if (r.status !== 0) throw Object.assign(new Error(`git ${args[0]} failed`), { slow: (r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT' })
  return r.stdout
}

/** What `git cat-file --batch` printed for these names, in order. Undefined for one that is not there. */
export function parseBatch(names: readonly string[], data: Buffer): (Buffer | undefined)[] {
  let at = 0
  return names.map((name) => {
    const end = data.indexOf(10, at)
    if (end === -1) throw new Error('git cat-file stopped early')
    const head = data.toString('utf8', at, end)
    at = end + 1
    if (head === `${name} missing`) return undefined
    const m = /^[0-9a-f]+ blob (\d+)$/.exec(head)
    if (!m) throw new Error('git gave something else than a file')
    const from = at
    at += Number(m[1]) + 1
    return data.subarray(from, at - 1)
  })
}
