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
  execFileSync(process.execPath, ['node_modules/esbuild/bin/esbuild', 'packages/cli/src/state.ts', '--bundle', '--platform=node', '--format=esm', `--outfile=${bundle}`], { cwd: ROOT, stdio: 'ignore' })
  const script = 'const { writeNew } = await import(process.argv[1]); for (let i = 0; i < 100; i++) writeNew(process.argv[2], "one.json", String(i))'
  await Promise.all(Array.from({ length: 4 }, () => promisify(execFile)(process.execPath, ['--input-type=module', '-e', script, new URL(`file:///${bundle.replace(/\\/g, '/')}`).href, dir])))
  expect(readdirSync(dir)).toEqual(['one.json'])
  expect(readFileSync(join(dir, 'one.json'), 'utf8')).toBe('99')
}, 60_000)
