// SPDX-License-Identifier: Apache-2.0
// The site's Docs page describes this package, so its tables must match the code.
import { readFileSync, readdirSync } from 'node:fs'
import { expect, it } from 'vitest'
import { COMMANDS, DEFAULT_RULES, SETTINGS } from '../../../src/lib/docs'
import { loadPolicy } from '../src/gate'
import { USAGE } from '../src/main'
import { toPolicyInput } from '../src/toolmap'

const read = (dir: string) => readdirSync(dir).filter((f) => f.endsWith('.ts')).map((f) => readFileSync(`${dir}/${f}`, 'utf8')).join('\n')
const source = read('packages/cli/src') + read('packages/mcp/src')

it('lists every setting the code reads, and no other', () => {
  const used = new Set([...source.matchAll(/(?<![A-Z_])AIRLOCK_[A-Z]+(?:_[A-Z]+)*(?!_)/g)].map((m) => m[0]))
  expect(SETTINGS.map((s) => s.name).sort()).toEqual([...used].sort())
})

it('lists only commands the package accepts', () => {
  const usage = USAGE + readFileSync('packages/mcp/src/index.ts', 'utf8')
  for (const { command } of COMMANDS) {
    const args = command.replace('npx @victorydriveventures/airlock-mcp ', '')
    expect(usage.replaceAll('(--session <id> | --stateless)', '--session <id>'), args).toContain(args)
  }
})

it('gives the number of services the package has rules for', () => {
  const { services } = JSON.parse(readFileSync('src/lib/services.json', 'utf8')) as { services: unknown[] }
  for (const file of ['src/lib/docs.ts', 'src/components/GuidePanel.tsx']) expect(readFileSync(file, 'utf8').match(/rules for (\d+)/)?.[1], file).toBe(String(services.length))
})

it('lists every command the package has', () => {
  const listed = COMMANDS.map((c) => c.command.replace('npx @victorydriveventures/airlock-mcp ', ''))
  const names = [...USAGE.matchAll(/\bairlock ((?:[a-z]+ ?)+)/g)].map((m) => m[1]!.trim())
  expect(names).toContain('receipt replay')
  for (const name of names) expect(listed.some((c) => c === name || c.startsWith(`${name} `)), name).toBe(true)
})

it('states the decisions the shipped policy makes, before and after reading the web', async () => {
  const evaluate = await loadPolicy('public/policy.wasm')
  const answer = (tool: string, web: boolean) => {
    const input = toPolicyInput(tool, {}, undefined, new Map())
    return evaluate({ ...input, taint_lineage: [...input.taint_lineage, ...(web ? ['UNTRUSTED_EXTERNAL'] : [])].sort() }).allow ? 'Allowed' : 'Refused'
  }
  // As in the gate, the extra label may only make the answer stricter.
  for (const r of DEFAULT_RULES) expect([r.what, answer(r.tool, false), answer(r.tool, false) === 'Refused' ? 'Refused' : answer(r.tool, true)]).toEqual([r.what, r.before, r.after])
})
