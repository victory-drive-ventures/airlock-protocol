// SPDX-License-Identifier: Apache-2.0
import { execFileSync, spawn } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const ROOT = fileURLToPath(new URL('../../..', import.meta.url))
export const tempDir = (): string => mkdtempSync(join(tmpdir(), 'airlock-'))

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
