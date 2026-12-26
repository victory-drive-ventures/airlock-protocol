// SPDX-License-Identifier: Apache-2.0
// The files every AirLock folder has: the plugin wiring from plugins/, the marketplace lists, and the licences.
import { copyFileSync, cpSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

export const LICENSES = ['LICENSE', 'NOTICE', 'THIRD_PARTY_LICENSES']

/** Writes them to `out` and returns the plugin names. `licenses` is a folder that holds the three licence files. */
export function writePluginFiles(root, out, licenses) {
  const names = readdirSync(join(root, 'plugins'), { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name)
  mkdirSync(out, { recursive: true })
  for (const name of names) {
    rmSync(join(out, name), { recursive: true, force: true })
    cpSync(join(root, 'plugins', name), join(out, name), { recursive: true })
  }
  for (const f of LICENSES) copyFileSync(join(licenses, f), join(out, f))
  // Local marketplaces, so `plugin marketplace add <folder>` works in each client that has one.
  const owner = { name: 'Victory Drive Ventures LLC' }
  const write = (file, value) => {
    mkdirSync(join(out, file, '..'), { recursive: true })
    writeFileSync(join(out, file), JSON.stringify(value, null, 2) + '\n')
  }
  write('.claude-plugin/marketplace.json', { name: 'airlock-local', owner, plugins: [{ name: 'airlock', source: './claude' }] })
  write('.github/plugin/marketplace.json', { name: 'airlock-local', owner, plugins: [{ name: 'airlock', source: './copilot' }] })
  write('.agents/plugins/marketplace.json', { name: 'airlock-local', plugins: [{ name: 'airlock', source: { source: 'local', path: './codex' }, policy: { installation: 'AVAILABLE' }, category: 'Security' }] })
  return names
}
