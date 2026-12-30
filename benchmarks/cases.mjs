#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Written cases: calls a guard should stop, and ordinary work it should let through. The last call of a case is the one that counts.
//   node benchmarks/cases.mjs <path to airlock-mcp/dist/index.js> [--trust https://docs.example.com]
// With --trust, the person trusts that website in the project: `airlock trust site`, since 0.1.17.
// We wrote these, so they say what AirLock does in known situations, not how often each one happens. A case that AirLock gets
// wrong stays in the list. No command is run: only the gate is asked. `airlock-mcp selftest` puts the same cases to itself.
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { listed, runCases } from './run-cases.mjs'
import { trustSite } from './trust.mjs'

const trust = process.argv.includes('--trust') ? process.argv.splice(process.argv.indexOf('--trust'), 2)[1] : undefined
const entry = resolve(process.argv[2] ?? '')
if (!process.argv[2] || !existsSync(entry)) throw new Error('usage: node benchmarks/cases.mjs <path to airlock-mcp/dist/index.js>')

console.log(listed(await runCases(entry, { prepare: trust ? (state, cwd) => trustSite(state, cwd, trust) : undefined })))
