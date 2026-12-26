#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Fails when a version of airlock-mcp is on npm without its entry in releases/airlock-mcp.json or its tags on GitHub.
import { fileURLToPath } from 'node:url'
import { readRecord, registryProblems } from './release-rules.mjs'

const problems = await registryProblems({ record: readRecord(fileURLToPath(new URL('..', import.meta.url))) })
for (const p of problems) console.error(`MISSING ${p}`)
if (problems.length) process.exitCode = 1
else console.log('Every version on npm is listed, has its tags, and has the recorded hash.')
