#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Bundles packages/<name> into one self-contained file plus the compiled policy.
//   node scripts/build-package.mjs <cli|mcp> [--out <dir>]
// Nothing here publishes.
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { basename, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { writePluginFiles } from './plugin-files.mjs'
import { policyRules } from './policy-rules.mjs'

const [, , name, flag, dir] = process.argv
if (!['cli', 'mcp'].includes(name) || (flag !== undefined && (flag !== '--out' || !dir))) {
  console.error('usage: build-package.mjs <cli|mcp> [--out <dir>]')
  process.exit(1)
}
const root = fileURLToPath(new URL('..', import.meta.url))
const pkg = join(root, 'packages', name)
const outdir = resolve(dir ?? join(pkg, 'dist'))
const { version } = JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8'))

mkdirSync(outdir, { recursive: true })
const rules = policyRules(readFileSync(join(root, 'policies/airlock.rego'), 'utf8'))
// The hooks start this file twice for every tool call, so what it does not need yet must cost nothing.
const quickStart = {
  name: 'quick-start',
  setup(b) {
    // An ESM import of a Node module reads every export at once. For some that loads much more: node:http then starts Node's whole web
    // client. A require() does not.
    b.onResolve({ filter: /^node:/ }, ({ path, kind, namespace }) => (kind === 'import-statement' && namespace !== 'node-builtin' ? { path, namespace: 'node-builtin' } : undefined))
    b.onLoad({ filter: /.*/, namespace: 'node-builtin' }, ({ path }) => ({ contents: `module.exports = require(${JSON.stringify(path)})`, loader: 'js' }))
    // Two lines of opa-wasm. Only a policy that reads YAML needs the YAML library, and AirLock's own does not. And asking whether
    // something is a `Response` loads the web client too, so bytes, which is all that AirLock passes, are recognised first.
    const lines = {
      'yaml.js': ['const yaml = require("yaml");', 'const yaml = { get parse() { return require("yaml").parse }, get stringify() { return require("yaml").stringify } };'],
      'opa.js': ['policyWasm instanceof Response ||', '!(policyWasm instanceof ArrayBuffer) && policyWasm instanceof Response ||'],
    }
    b.onLoad({ filter: /opa-wasm[\\/]src[\\/](builtins[\\/]yaml|opa)\.js$/ }, ({ path }) => {
      const text = readFileSync(path, 'utf8'), [from, to] = lines[basename(path)]
      if (text.split(from).length !== 2) throw new Error(`opa-wasm has changed: ${basename(path)} has no single "${from}"`)
      return { contents: text.replace(from, to), loader: 'js' }
    })
  },
}
/** `check` is the policy check's own result, which only a finished bundle can compute. */
const bundle = (check) => build({
  absWorkingDir: root,
  entryPoints: [join(pkg, 'src/index.ts')],
  outfile: join(outdir, 'index.js'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  legalComments: 'none',
  // yaml and sprintf-js (used by opa-wasm) are CommonJS and call require() for Node built-ins.
  banner: { js: `#!/usr/bin/env node\n// SPDX-License-Identifier: Apache-2.0\nimport { createRequire as __createRequire } from 'node:module'\nconst require = __createRequire(import.meta.url)` },
  define: { __AIRLOCK_VERSION__: JSON.stringify(version), __AIRLOCK_POLICY_RULES__: JSON.stringify(rules), __AIRLOCK_POLICY_CHECK__: JSON.stringify(check) },
  metafile: true,
  plugins: [quickStart],
  logLevel: 'warning',
})
copyFileSync(join(root, 'public/policy.wasm'), join(outdir, 'policy.wasm'))
await bundle(null)
// A conflict, a rule nothing reaches or an unexpected allow exits 1 here, so such a policy is never packaged.
const { policy_sha256, result_sha256 } = JSON.parse(execFileSync(process.execPath, [join(outdir, 'index.js'), 'policy', 'check', '--json'], { encoding: 'utf8' }))
const result = await bundle({ policy_sha256, result_sha256 })
const notices = dir ? mkdtempSync(join(tmpdir(), 'airlock-notices-')) : pkg
for (const f of ['LICENSE', 'NOTICE']) copyFileSync(join(root, f), join(notices, f))
// The bundle contains these packages, so their notices travel with it.
const deps = [['@open-policy-agent/opa-wasm', ''], ['sprintf-js', ''], ['yaml', '@open-policy-agent/opa-wasm/node_modules/']]
writeFileSync(join(notices, 'THIRD_PARTY_LICENSES'), deps.map(([d, under]) => `${d}\n\n${readFileSync(join(root, 'node_modules', under + d, 'LICENSE'), 'utf8').trim()}\n`).join(`\n${'-'.repeat(72)}\n\n`))
if (name === 'mcp') {
  // `airlock-mcp connect <agent>`: the setup script, and the plugin files it installs.
  copyFileSync(join(root, 'scripts/connect.mjs'), join(outdir, 'connect.mjs'))
  // `airlock-mcp setup`: finds the agents on this computer and runs connect for each.
  copyFileSync(join(root, 'scripts/setup.mjs'), join(outdir, 'setup.mjs'))
  // `airlock-mcp selftest`: the benchmark's written cases, in one file with the program that runs them.
  await build({ absWorkingDir: root, entryPoints: [join(root, 'scripts/selftest.mjs')], outfile: join(outdir, 'selftest.mjs'), bundle: true, format: 'esm', platform: 'node', target: 'node20', legalComments: 'none', banner: { js: '// SPDX-License-Identifier: Apache-2.0' }, define: { __AIRLOCK_VERSION__: JSON.stringify(version) }, logLevel: 'warning' })
  // `airlock-mcp receipts`: the page, and the script that fills it with the local ledger.
  copyFileSync(join(root, 'scripts/receipts.mjs'), join(outdir, 'receipts.mjs'))
  copyFileSync(join(root, 'scripts/morning.mjs'), join(outdir, 'morning.mjs'))
  copyFileSync(join(root, 'viewer/receipts.html'), join(outdir, 'receipts.html'))
  rmSync(join(outdir, 'plugins'), { recursive: true, force: true })
  writePluginFiles(root, join(outdir, 'plugins'), notices)
  writeFileSync(join(outdir, 'plugins/VERSION'), `${version}\n`)
}
if (dir) rmSync(notices, { recursive: true, force: true })

// One-way boundary, checked on what was really bundled rather than on import strings.
const allowed = /^(packages\/(cli|mcp)\/src\/|src\/(lib|wire)\/|spec\/|node_modules\/(@open-policy-agent\/opa-wasm|sprintf-js|yaml)\/|(\.\.\/tarmac-core|node_modules\/@airlock\/tarmac)\/)/
// esbuild lists the values defined above as inputs too.
const defined = ['<define:__AIRLOCK_POLICY_CHECK__>', '<define:__AIRLOCK_POLICY_RULES__>']
const stray = Object.keys(result.metafile.inputs).filter((i) => !i.startsWith('node-builtin:')).map((i) => i.replace(/\\/g, '/')).filter((i) => !allowed.test(i) && !defined.includes(i))
if (stray.length) throw new Error(`bundled files from outside the open layers: ${stray.join(', ')}`)
// Nothing that ships may name the computer it was built on.
const home = homedir().replace(/\\/g, '/').toLowerCase()
const named = readdirSync(outdir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name)).filter((f) => readFileSync(f, 'latin1').replace(/\\+/g, '/').toLowerCase().includes(home))
if (named.length) throw new Error(`built files contain this computer's home folder: ${named.join(', ')}`)
console.log(`built ${relative(root, join(outdir, 'index.js'))} (${Math.round(result.metafile.outputs[Object.keys(result.metafile.outputs)[0]].bytes / 1024)} KB, ${Object.keys(result.metafile.inputs).length} inputs)`)
