// SPDX-License-Identifier: Apache-2.0
import { execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const ROOT = fileURLToPath(new URL('../../..', import.meta.url))
const made: string[] = []
/** A folder of its own for a test. It goes away when the test file is done. */
export function tempDir(prefix = 'airlock-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  made.push(dir)
  return dir
}
export function removeTempDirs(): void {
  for (const dir of made.splice(0)) {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
    } catch {
      // Something that a test started still has a file open there. That is no reason for the test to fail.
    }
  }
}
// Playwright uses this file too, and has no setup file that removes them.
process.once('exit', removeTempDirs)

/** Builds into a private folder, so tests never depend on (or race over) packages/<name>/dist. */
export function buildPackage(name: 'cli' | 'mcp'): string {
  const out = tempDir()
  execFileSync(process.execPath, ['scripts/build-package.mjs', name, '--out', out], { cwd: ROOT })
  return join(out, 'index.js')
}

export interface Run {
  code: number | null
  stdout: string
  stderr: string
}
/** `stdin: null` leaves the pipe open, like a client that never finishes writing. */
export function run(entry: string, args: string[], stdin: string | null, env: Record<string, string>): Promise<Run> {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [entry, ...args], { env: { ...process.env, ...env } })
    const r: Run = { code: null, stdout: '', stderr: '' }
    p.stdout.on('data', (d) => (r.stdout += d))
    p.stderr.on('data', (d) => (r.stderr += d))
    p.stdin.on('error', () => undefined)
    p.on('error', reject)
    p.on('close', (code) => resolve({ ...r, code }))
    if (stdin !== null) p.stdin.end(stdin)
  })
}
