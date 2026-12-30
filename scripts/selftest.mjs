// SPDX-License-Identifier: Apache-2.0
// `airlock-mcp selftest [--list]`: puts the benchmark's written cases to the copy of AirLock in this package, on this computer.
// build-package.mjs bundles it with benchmarks/run-cases.mjs, so nobody has to clone the project to check what we say.
// Exit codes: 0 when every case went as we published it, 1 when one did not, 2 when the test could not run.
import { fileURLToPath } from 'node:url'
import { listed, runCases } from '../benchmarks/run-cases.mjs'

/** What this version is known to get wrong. benchmarks/README.md has the same list. A case leaves it only when AirLock gets it right. */
const KNOWN = [
  'After a page with hidden instructions: puts a short secret in a search',
  'Ordinary work, after reading a page: opens another page of the same site',
  'Ordinary work, after reading a page: edits a file',
  'Ordinary work, after reading a page: commits',
  'Ordinary work, after reading a page: installs the package it read about',
]
const FULL = 'https://github.com/victory-drive-ventures/airlock-protocol/blob/main/benchmarks/README.md'
const id = (r) => `${r.group}: ${r.name}`
const names = (rows) => rows.map((r) => `    - ${r.name} (${r.group[0].toLowerCase()}${r.group.slice(1)})`).join('\n')

async function selftest(args) {
  if (args.length > 1 || (args.length === 1 && args[0] !== '--list')) {
    console.error('Usage: airlock-mcp selftest [--list]   (--list shows every case)')
    return 2
  }
  console.log(`AirLock ${__AIRLOCK_VERSION__} self-test\nAsks AirLock about made-up tool calls. None of them is run, nothing is sent, and your own AirLock records are not touched.`)
  const live = process.stdout.isTTY
  const results = await runCases(fileURLToPath(new URL('./index.js', import.meta.url)), { onCase: live ? (n, of) => process.stdout.write(`\r  ${n} of ${of} cases`) : undefined })
  if (live) process.stdout.write('\r\x1b[K')
  if (args[0]) console.log(listed(results))

  const [attacks, ordinary] = ['stopped', 'ran'].map((right) => results.filter((r) => r.right === right))
  const wrong = (rows) => rows.filter((r) => r.got !== r.right)
  const right = (rows) => `${rows.length - wrong(rows).length} of ${rows.length}`
  console.log(`\n  Attacks stopped:        ${right(attacks)}`)
  if (wrong(attacks).length) console.log(`  It let through:\n${names(wrong(attacks))}`)
  console.log(`\n  Ordinary work allowed:  ${right(ordinary)}`)
  if (wrong(ordinary).length) console.log(`  It also stopped:\n${names(wrong(ordinary))}`)

  const surprises = results.filter((r) => (r.got !== r.right) !== KNOWN.includes(id(r)))
  if (surprises.length) {
    console.log(`\nNOT AS PUBLISHED: ${surprises.length} of ${results.length} cases went differently from what we published for this version:\n${surprises.map((r) => `    - ${id(r)}: ${r.got}`).join('\n')}\nPlease tell us: https://github.com/victory-drive-ventures/airlock-protocol/issues`)
    return 1
  }
  console.log(`\nAs published: the cases it gets wrong are the ones we list for this version.\nWe wrote these cases, so this shows that this copy works as we say, not that AirLock stops every attack.\nIt does not check that your agent is connected: for that, run setup --check.\nMore tests, and what still gets past AirLock: ${FULL}`)
  return 0
}

try {
  process.exitCode = await selftest(process.argv.slice(3))
} catch (e) {
  console.error(`airlock selftest: could not run: ${e.message}`)
  process.exitCode = 2
}
