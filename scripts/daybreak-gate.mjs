#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Daybreak -- Morning Human Release Gate. `npm publish` runs this first (prepublishOnly) and it always
// refuses unless a person sets the release phrase for exactly this package version. `--dry-run` passes.
// airlock-mcp also needs its entry in releases/airlock-mcp.json, its tag on GitHub, and passing tests on that exact commit.
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { publishProblems, readRecord } from './release-rules.mjs'

const { name, version } = JSON.parse(readFileSync('package.json', 'utf8'))
const phrase = `release ${name}@${version}`
if (process.env.npm_config_dry_run === 'true') {
  console.error(`gate: daybreak -- dry run of ${name}@${version}, nothing is published`)
} else if (process.env.AIRLOCK_DAYBREAK_RELEASE !== phrase) {
  console.error(`gate: daybreak -- refused. A person must set AIRLOCK_DAYBREAK_RELEASE="${phrase}" to publish.`)
  process.exit(1)
} else {
  const root = fileURLToPath(new URL('..', import.meta.url))
  const record = readRecord(root)
  // The record covers one package. Any other needs its own before it can be published from here.
  const problems = name !== record.package ? [`${name} has no release record`] : await publishProblems({
    root, version, record,
    pack: () => {
      const [packed] = Object.values(JSON.parse(execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], shell: process.platform === 'win32' })))
      return packed.integrity
    },
  })
  for (const p of problems) console.error(`gate: daybreak -- refused. ${p}`)
  if (problems.length) process.exit(1)
  console.error(`gate: daybreak -- ${name}@${version} is recorded, tagged and tested`)
}
