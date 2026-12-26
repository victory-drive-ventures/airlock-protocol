#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Daybreak -- Morning Human Release Gate. `npm publish` runs this first (prepublishOnly) and it always
// refuses unless a person sets the release phrase for exactly this package version. `--dry-run` passes.
import { readFileSync } from 'node:fs'

const { name, version } = JSON.parse(readFileSync('package.json', 'utf8'))
const phrase = `release ${name}@${version}`
if (process.env.npm_config_dry_run === 'true') {
  console.error(`gate: daybreak -- dry run of ${name}@${version}, nothing is published`)
} else if (process.env.AIRLOCK_DAYBREAK_RELEASE !== phrase) {
  console.error(`gate: daybreak -- refused. A person must set AIRLOCK_DAYBREAK_RELEASE="${phrase}" to publish.`)
  process.exit(1)
}
