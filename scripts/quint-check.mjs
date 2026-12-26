// SPDX-License-Identifier: Apache-2.0
// Model-checks the Quint specs listed in spec/quint/checks.json.
//
//   hold     the simulator must find no violation (safety invariants)
//   violate  the simulator must find one: a witness (the model reaches the state at all)
//            or a recorded finding that the current design does not meet
//
// Each spec's `quint test` runs first. Runs are seeded, so a failure reproduces.
// Usage: node scripts/quint-check.mjs [--samples N] [--steps N] [--seed N]
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 ? process.argv[i + 1] : fallback
}
const manifest = JSON.parse(readFileSync('spec/quint/checks.json', 'utf8'))
const samples = arg('samples', String(manifest.samples ?? 10000))
const steps = arg('steps', String(manifest.steps ?? 25))
const seed = arg('seed', String(manifest.seed ?? 1))

const quint = (args) => {
  // Every argument comes from checks.json or a number flag; refuse anything a shell would read.
  if (args.some((a) => !/^[\w./-]+$/.test(a))) throw new Error(`quint-check: unsafe argument in ${JSON.stringify(args)}`)
  const r = spawnSync(['npx', '--no-install', 'quint', ...args].join(' '), { encoding: 'utf8', shell: true })
  return { code: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}`.split('\n').filter((l) => !l.startsWith('[DEBUG]')).join('\n') }
}

let failed = 0
for (const spec of manifest.specs) {
  const t = quint(['test', spec.file])
  const testOk = t.code === 0
  console.log(`${testOk ? 'ok  ' : 'FAIL'} test     ${spec.file}`)
  if (!testOk) {
    failed++
    console.log(t.out)
  }
  for (const check of spec.checks) {
    const r = quint(['run', spec.file, '--invariant', check.invariant, '--max-samples', samples, '--max-steps', steps, '--seed', seed])
    const violated = /\[violation\]/.test(r.out)
    const clean = r.code === 0 && /No violation found/.test(r.out)
    const ok = check.expect === 'hold' ? clean : violated
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${check.expect.padEnd(8)} ${check.invariant}${check.note ? `  (${check.note})` : ''}`)
    if (!ok) {
      failed++
      console.log(r.out.trim().split('\n').slice(-40).join('\n'))
    }
  }
}
if (failed) {
  console.error(`quint-check: ${failed} check(s) did not match their expected outcome`)
  process.exit(1)
}
console.log(`quint-check: all checks matched (samples ${samples}, steps ${steps}, seed ${seed})`)
