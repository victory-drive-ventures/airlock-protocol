#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Writes dist-plugins/: one ready-to-load folder per client, each with its own copy of the entrypoint.
//   node scripts/build-plugins.mjs [--share] [--out <dir>]     (run `npm run build:packages` first)
// --share leaves this machine's paths out, for a copy that goes to someone else: they run connect.mjs in it.
// Clients copy a plugin into their own cache, so a plugin must not reach outside its folder.
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { LICENSES, writePluginFiles } from './plugin-files.mjs'

const root = fileURLToPath(new URL('..', import.meta.url))
const share = process.argv[2] === '--share'
const [flag, dir] = process.argv.slice(share ? 3 : 2)
if (flag !== undefined && (flag !== '--out' || !dir)) {
  console.error('usage: build-plugins.mjs [--share] [--out <dir>]')
  process.exit(1)
}
const out = resolve(dir ?? join(root, share ? 'dist-share/airlock' : 'dist-plugins'))
const built = join(root, 'packages/mcp')
if (!existsSync(join(built, 'dist/index.js'))) throw new Error('packages/mcp/dist is missing: run `npm run build:packages` first')

const names = writePluginFiles(root, out, built)
for (const name of names) {
  const target = join(out, name)
  mkdirSync(join(target, 'scripts'))
  // .mjs, because a plugin folder has no package.json to say "type": "module".
  copyFileSync(join(built, 'dist/index.js'), join(target, 'scripts/airlock.mjs'))
  copyFileSync(join(built, 'dist/policy.wasm'), join(target, 'scripts/policy.wasm'))
  for (const f of LICENSES) copyFileSync(join(built, f), join(target, f))
  // Clients that give a hook no plugin-root variable get this machine's absolute path.
  if (share) continue
  const entry = join(target, 'scripts/airlock.mjs').replace(/\\/g, '/')
  for (const e of readdirSync(target, { recursive: true, withFileTypes: true })) {
    if (!e.isFile() || !e.name.endsWith('.json')) continue
    const file = join(e.parentPath, e.name)
    const text = readFileSync(file, 'utf8')
    if (text.includes('{{AIRLOCK_ENTRY}}')) writeFileSync(file, text.replaceAll('{{AIRLOCK_ENTRY}}', entry))
  }
}
// One command per client: `node connect.mjs <agent>`.
copyFileSync(join(root, 'scripts/connect.mjs'), join(out, 'connect.mjs'))
console.log(`wrote ${names.length} plugins to ${out}`)
