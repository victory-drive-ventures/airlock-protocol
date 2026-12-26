// SPDX-License-Identifier: Apache-2.0
import { execFile, execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { expect, it } from 'vitest'
import { ROOT, tempDir } from './helpers'

// On Windows, two processes that replace the same file at once used to fail with EPERM.
it('processes can replace the same file at the same time', async () => {
  const dir = tempDir()
  const bundle = join(tempDir(), 'state.mjs')
  // Through its module: on Linux and macOS the file in bin/ is a program, not a script that Node.js can run.
  const build = 'import { buildSync } from "esbuild"; buildSync({ entryPoints: ["packages/cli/src/state.ts"], bundle: true, platform: "node", format: "esm", outfile: process.argv[1] })'
  execFileSync(process.execPath, ['--input-type=module', '-e', build, bundle], { cwd: ROOT, stdio: 'pipe' })
  const script = 'const { writeNew } = await import(process.argv[1]); for (let i = 0; i < 100; i++) writeNew(process.argv[2], "one.json", String(i))'
  await Promise.all(Array.from({ length: 4 }, () => promisify(execFile)(process.execPath, ['--input-type=module', '-e', script, new URL(`file:///${bundle.replace(/\\/g, '/')}`).href, dir])))
  expect(readdirSync(dir)).toEqual(['one.json'])
  expect(readFileSync(join(dir, 'one.json'), 'utf8')).toBe('99')
}, 60_000)
