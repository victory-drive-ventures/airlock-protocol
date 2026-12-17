// SPDX-License-Identifier: Apache-2.0
// Builds the release artifacts (npm tarball, Python wheel + sdist, server.json) for airlock-protocol.
//
//   node packaging/build.mjs --out <dir> [--python <exe with the "build" module>] [--release]
//
// The npm package is built from the v1.0-freeze tag of this repository and of the Apache-2.0 substrate
// (../tarmac-core), read straight from git, never from the working tree. Post-freeze code therefore cannot
// leak into it: every bundled file is checked against an allow-list. Only packaging/ is newer than the tag.
// Nothing here publishes. --release also requires a `repository` in packaging/npm/package.json.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const TAG = 'v1.0-freeze'
const HERE = dirname(fileURLToPath(import.meta.url))
const REPO = resolve(HERE, '..')
const CORE = resolve(REPO, '../tarmac-core')
// Gitignored. Not under node_modules: tsc emits no declarations for files there.
const WORK = join(HERE, '.build')
const arg = (name) => (process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : undefined)
const posix = (p) => p.replace(/\\/g, '/')
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')
const lf = (file) => readFileSync(file, 'utf8').replace(/\r\n/g, '\n')
const put = (file, data) => {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, data)
}

const CORE_MODULES = ['crypto', 'interfaces', 'policy/wasm', 'primitives/dsse', 'primitives/jetway', 'primitives/merkle', 'primitives/reef', 'primitives/step-up', 'primitives/visa', 'internal/beacon/crl-lite']
// Names that must never appear in a public artifact. Written so this file does not contain them.
const FORBIDDEN = [
  ['downstream or commercial name', /\b(?:lagoo[n]|sovra[n]\w*|besovra[n]|wello[s]|wellvers[e]|endgam[e])\b|@tarmac\/|@island\/|@vdv\//i],
  ['false patent marking', /\bpatente[d]\b/i],
  ['patent application number', /\b6[0-9]\/\d{3},?\d{3}\b/],
  ['local path', /[A-Za-z]:[\\/]Users[\\/]|file:\.\./],
]

function fromTag(repo, paths, dest) {
  for (const path of paths) {
    put(join(dest, path), execFileSync('git', ['-C', repo, 'show', `${TAG}:${path}`], { maxBuffer: 1 << 26 }))
  }
}

function walk(dir) {
  return readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => posix(relative(dir, join(e.parentPath, e.name)))).sort()
}

function checkPublic(dir) {
  const problems = []
  for (const name of walk(dir)) {
    if (name.endsWith('.wasm')) continue
    const text = readFileSync(join(dir, name), 'utf8')
    for (const [what, pattern] of FORBIDDEN) if (pattern.test(text)) problems.push(`${name}: ${what} (${text.match(pattern)[0]})`)
  }
  if (!/Patent pending/.test(readFileSync(join(dir, 'README.md'), 'utf8'))) problems.push('README.md: "Patent pending" is missing')
  if (problems.length) throw new Error(`refusing to package:\n  ${problems.join('\n  ')}`)
}

async function buildNpm() {
  const src = join(WORK, 'src')
  const pkg = join(WORK, 'npm')
  const wire = execFileSync('git', ['-C', REPO, 'ls-tree', '-r', '--name-only', TAG, 'src/wire'], { encoding: 'utf8' }).split('\n').filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
  fromTag(REPO, [...wire, 'src/lib/airlock.ts', 'spec/airlock-pep.ts', 'scripts/airlock-mcp-proxy.mjs', 'public/policy.wasm'], join(src, 'airlock'))
  // The frozen LICENSE names the inventor; the rights were assigned to the LLC, so the current file is used.
  put(join(src, 'airlock/LICENSE'), lf(join(REPO, 'LICENSE')))
  fromTag(CORE, CORE_MODULES.map((m) => `src/${m}.ts`), join(src, 'substrate'))
  copyFileSync(join(HERE, 'npm/runtime.ts'), join(src, 'airlock/runtime.ts'))
  const barrel = join(src, 'substrate/index.ts')
  put(barrel, CORE_MODULES.map((m) => `export * from "./src/${m}";`).join('\n') + '\n')

  const result = await build({
    entryPoints: { wire: join(src, 'airlock/src/wire/index.ts'), runtime: join(src, 'airlock/runtime.ts') },
    outdir: join(pkg, 'dist'),
    absWorkingDir: src,
    bundle: true,
    splitting: true,
    format: 'esm',
    platform: 'neutral',
    target: 'es2022',
    legalComments: 'none',
    banner: { js: '// SPDX-License-Identifier: Apache-2.0' },
    alias: { '@airlock/tarmac/internal/beacon': barrel, '@airlock/tarmac': barrel },
    external: ['@open-policy-agent/opa-wasm'],
    metafile: true,
    logLevel: 'warning',
  })
  const stray = Object.keys(result.metafile.inputs).filter((i) => !/^(airlock|substrate)\//.test(i))
  if (stray.length) throw new Error(`bundled files from outside ${TAG}: ${stray.join(', ')}`)

  // Declarations: emit, then point the substrate specifiers at the emitted files and add extensions.
  const tsconfig = join(src, 'tsconfig.json')
  put(tsconfig, JSON.stringify({
    compilerOptions: {
      target: 'es2023', lib: ['ES2023', 'DOM'], module: 'esnext', moduleResolution: 'bundler', strict: true, skipLibCheck: true, types: [],
      declaration: true, emitDeclarationOnly: true, removeComments: true, newLine: 'lf', rootDir: '.', outDir: posix(join(pkg, 'types')),
      paths: { '@airlock/tarmac': ['./substrate/index.ts'], '@airlock/tarmac/internal/beacon': ['./substrate/index.ts'] },
    },
    files: ['airlock/src/wire/index.ts', 'airlock/runtime.ts'],
  }))
  execFileSync(process.execPath, [join(REPO, 'node_modules/typescript/bin/tsc'), '-p', tsconfig], { stdio: 'inherit' })
  const types = join(pkg, 'types')
  if (walk(types).length < wire.length) throw new Error('declarations are missing')
  for (const name of walk(types)) {
    const file = join(types, name)
    let to = posix(relative(dirname(file), join(types, 'substrate/index')))
    if (!to.startsWith('.')) to = `./${to}`
    put(file, readFileSync(file, 'utf8')
      .replace(/(["'])@airlock\/tarmac(?:\/internal\/beacon)?\1/g, `"${to}"`)
      .replace(/(\bfrom\s+|\bimport\()(["'])(\.{1,2}\/[^"']+?)(?:\.js)?\2/g, '$1"$3.js"'))
  }

  const manifest = JSON.parse(lf(join(HERE, 'npm/package.json')))
  if (process.argv.includes('--release') && !manifest.repository) throw new Error('--release: packaging/npm/package.json has no "repository"; npm provenance requires the public repository URL')
  const frozen = JSON.parse(execFileSync('git', ['-C', REPO, 'show', `${TAG}:package.json`], { encoding: 'utf8' }))
  const server = JSON.parse(lf(join(HERE, 'server.json')))
  const agree = [manifest.version, server.version, server.packages[0].version].every((v) => v === frozen.version) && server.name === manifest.mcpName && server.packages[0].identifier === manifest.name && server.packages.length === 1
  if (!agree) throw new Error(`package.json and server.json must agree with each other and with ${TAG} (${frozen.version})`)
  put(join(pkg, 'package.json'), JSON.stringify(manifest, null, 2) + '\n')
  put(join(pkg, 'README.md'), lf(join(HERE, 'npm/README.md')))
  put(join(pkg, 'bin/cli.mjs'), lf(join(HERE, 'npm/cli.mjs')))
  for (const [from, to] of [['scripts/airlock-mcp-proxy.mjs', 'bin/airlock-mcp-proxy.mjs'], ['public/policy.wasm', 'bin/policy.wasm'], ['LICENSE', 'LICENSE']]) copyFileSync(join(src, 'airlock', from), join(pkg, to))
  // The frozen NOTICE says the code depends on the substrate package; here that code is bundled.
  put(join(pkg, 'NOTICE'), 'AirLock Protocol (airlock-protocol)\nCopyright 2026 Victory Drive Ventures LLC\n\nLicensed under the Apache License, Version 2.0 (see LICENSE).\n\nBundles parts of @airlock/tarmac, also Copyright 2026 Victory Drive Ventures LLC, Apache License 2.0.\n')
  checkPublic(pkg)
  return pkg
}

function buildPython(python, out) {
  const stage = join(WORK, 'python')
  cpSync(join(HERE, 'python'), stage, { recursive: true, filter: (p) => !/__pycache__|\.pytest_cache|[\\/]dist$/.test(p) })
  for (const name of walk(stage)) put(join(stage, name), lf(join(stage, name)))
  for (const f of ['LICENSE', 'NOTICE']) copyFileSync(join(REPO, f), join(stage, f))
  checkPublic(stage)
  execFileSync(python, ['-m', 'build', '--outdir', out, stage], { stdio: ['ignore', 'ignore', 'inherit'] })
}

const out = resolve(arg('--out') ?? join(WORK, 'out'))
rmSync(WORK, { recursive: true, force: true })
mkdirSync(WORK, { recursive: true })
mkdirSync(out, { recursive: true })
if (readdirSync(out).length) throw new Error(`--out ${out} is not empty`)
const pkg = await buildNpm()
// Digest of the package contents: stable across machines, unlike the gzip bytes of the tarball.
const listing = walk(pkg).map((f) => `${sha256(readFileSync(join(pkg, f)))}  ${f}\n`).join('')
put(join(out, 'npm-contents.sha256'), listing)
const npmCli = join(dirname(process.execPath), process.platform === 'win32' ? 'node_modules/npm/bin/npm-cli.js' : '../lib/node_modules/npm/bin/npm-cli.js')
const [packed] = JSON.parse(execFileSync(process.execPath, [npmCli, 'pack', pkg, '--pack-destination', out, '--json'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }))
if (arg('--python')) buildPython(arg('--python'), out)
put(join(out, 'server.json'), lf(join(HERE, 'server.json')))
console.log(JSON.stringify({ source: TAG, npm: packed.filename, files: packed.entryCount, unpacked: packed.unpackedSize, contents_sha256: sha256(listing), artifacts: readdirSync(out).sort() }, null, 2))
if (!existsSync(join(out, packed.filename))) throw new Error('npm pack wrote no tarball')
