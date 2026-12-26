#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Rebuilds a published airlock-mcp from its public source and compares every file with the one on npm.
//   node scripts/verify-release.mjs 0.1.12            needs git, Node.js 24, npm and tar
//   node scripts/verify-release.mjs 0.1.12 --policy   also compiles the Rego again; needs the OPA version in the record
//   node scripts/verify-release.mjs 0.1.12 --keep     leaves the work folder
// Exits 0 only when every file matches. Text files are compared without regard to CRLF or LF: the first releases were
// packed on Windows, and npm has their CRLF copies. Files that differ only in that way are counted and printed.
// A version that is not on npm yet is compared with the hash of its files in the record instead, so its tag can be tested first.
// Up to 0.1.4, policy.wasm is a known exception, which is printed too: see RELEASES.md.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { compilePolicy } from './compile-policy.mjs'
import { contentsSha256, lf } from './release-rules.mjs'

const root = fileURLToPath(new URL('..', import.meta.url))
const record = JSON.parse(readFileSync(join(root, 'releases/airlock-mcp.json'), 'utf8'))
const [version, ...flags] = process.argv.slice(2)
const release = Object.hasOwn(record.releases, version ?? '') ? record.releases[version] : undefined
if (!release || flags.some((f) => f !== '--policy' && f !== '--keep')) {
  console.error(`usage: verify-release.mjs <version> [--policy] [--keep]\nversions: ${Object.keys(record.releases).join(', ')}`)
  process.exit(1)
}

const work = mkdtempSync(join(tmpdir(), 'airlock-verify-'))
const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] })
// npm is a .cmd file on Windows, which needs a shell. Every argument is fixed or comes from the record.
const npm = (args, cwd) => execFileSync('npm', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], shell: process.platform === 'win32' })
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')

/** Uses the clone beside this one when it has the tag, and GitHub when it does not. */
function checkout(name, local, url, tag) {
  let from = url
  if (existsSync(join(local, '.git'))) {
    try {
      run('git', ['-C', local, 'rev-parse', '-q', '--verify', `refs/tags/${tag}`])
      from = local
    } catch { /* not fetched here */ }
  }
  run('git', ['clone', '-q', '--no-checkout', '-c', 'core.autocrlf=false', from, name], work)
  run('git', ['-C', name, 'checkout', '-q', '--detach', `refs/tags/${tag}`], work)
  console.log(`${name}: ${tag} (${run('git', ['-C', join(work, name), 'rev-parse', '--short', 'HEAD']).trim()}) from ${from === url ? url : 'the clone on this computer'}`)
}

function files(dir) {
  return new Map(readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => {
    const path = join(e.parentPath, e.name)
    return [relative(dir, path).split(sep).join('/'), readFileSync(path)]
  }))
}

const problems = []
try {
  checkout('airlock-protocol', root, record.repositories.airlock, release.airlock)
  checkout('tarmac-core', join(root, '../tarmac-core'), record.repositories.tarmac, release.tarmac)
  const source = join(work, 'airlock-protocol')
  // tarmac-core first: the bundle contains the OPA evaluator from its node_modules.
  for (const dir of [join(work, 'tarmac-core'), source]) npm(['ci', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline', '--silent'], dir)
  run(process.execPath, ['scripts/build-package.mjs', 'mcp'], source)
  const onNpm = await fetch(`https://registry.npmjs.org/${record.package.replace('/', '%2f')}`).then((r) => (r.ok ? r.json() : Promise.reject(new Error(`npm answered ${r.status}`)))).then((p) => Object.hasOwn(p.versions, version))
  for (const d of ['built', 'published']) mkdirSync(join(work, d))
  npm(['pack', '--ignore-scripts', '--silent', '--pack-destination', '../../../built'], join(source, 'packages/mcp'))
  if (onNpm) npm(['pack', '--ignore-scripts', '--silent', `${record.package}@${version}`], join(work, 'published'))
  const trees = (onNpm ? ['built', 'published'] : ['built']).map((d) => {
    const [tgz] = readdirSync(join(work, d))
    const bytes = readFileSync(join(work, d, tgz))
    run('tar', ['-xzf', tgz], join(work, d))
    return { bytes, files: files(join(work, d, 'package')) }
  })
  const [built, published = built] = trees
  const contents = contentsSha256(built.files)
  if (release.contents_sha256 ? contents !== release.contents_sha256 : !onNpm) problems.push(`the build has other files than the record: contents_sha256 is ${contents}`)

  const integrity = `sha512-${createHash('sha512').update(published.bytes).digest('base64')}`
  if (onNpm && integrity !== release.integrity) problems.push(`npm serves other bytes than the record: ${integrity}`)
  let endings = 0
  let exception = false
  for (const path of new Set([...built.files.keys(), ...published.files.keys()])) {
    const [a, b] = [built.files.get(path), published.files.get(path)]
    if (!a) problems.push(`only on npm: ${path}`)
    else if (!b) problems.push(`only in the build: ${path}`)
    else if (!a.equals(b)) {
      if (lf(a).equals(lf(b))) endings++
      else if (path === 'dist/policy.wasm' && release.policy_compiled_sha256 === sha256(a) && release.policy_sha256 === sha256(b)) exception = true
      else problems.push(`different: ${path} (built ${sha256(a).slice(0, 12)}, npm ${sha256(b).slice(0, 12)})`)
    }
  }
  const wasm = published.files.get('dist/policy.wasm')
  if (!wasm || sha256(wasm) !== release.policy_sha256) problems.push('policy.wasm on npm does not have the recorded hash')

  if (flags.includes('--policy')) {
    const hash = sha256(compilePolicy(source))
    if (hash === release.policy_sha256) console.log(`policy: policies/airlock.rego compiles to the published policy.wasm (${hash.slice(0, 12)})`)
    else if (hash === release.policy_compiled_sha256) exception = true
    else problems.push(`policy: the Rego compiles to ${hash}, npm has ${release.policy_sha256}`)
  }
  if (!problems.length) {
    const matched = published.files.size - (built.files.get('dist/policy.wasm').equals(wasm) ? 0 : 1)
    const how = built.bytes.equals(published.bytes) ? 'the whole package is identical, byte for byte' : `${matched} of ${published.files.size} files match${endings ? `, ${endings} of them apart from line endings` : ''}`
    if (exception) console.log('policy: npm has other bytes than this Rego compiles to, a known exception up to 0.1.4 (see RELEASES.md)')
    console.log(onNpm ? `MATCH ${record.package}@${version}: ${how}` : `NOT ON NPM YET ${record.package}@${version}: the build has the ${built.files.size} files in the record`)
  }
} catch (e) {
  problems.push(e.message)
} finally {
  if (flags.includes('--keep')) console.log(`kept ${work}`)
  else rmSync(work, { recursive: true, force: true })
}
for (const p of problems) console.error(`MISMATCH ${p}`)
process.exit(problems.length ? 1 : 0)
