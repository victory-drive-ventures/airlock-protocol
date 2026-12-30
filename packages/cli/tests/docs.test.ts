// SPDX-License-Identifier: Apache-2.0
// The site's Docs page describes this package, so its tables must match the code.
import { readFileSync, readdirSync } from 'node:fs'
import { expect, it } from 'vitest'
import { CASES, COMMANDS, COMPARED, DEFAULT_RULES, PAGE_ATTACKS, REFUSAL, RESULTS, SETTINGS, STOPPED } from '../../../src/lib/docs'
import { USAGE } from '../src/main'
import { buildPackage, run, tempDir } from './helpers'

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

it('says for every command that it is free', () => {
  const free = readFileSync('LICENSING.md', 'utf8').split('\n').filter((l) => /^\| .* \| Yes \| +\| +\|$/.test(l)).join('\n')
  const names = new Set([...[...USAGE.matchAll(/^ {2}airlock ([a-z]+)/gm)].map((m) => m[1]!), ...COMMANDS.map((c) => /airlock-mcp ([a-z]+)/.exec(c.command)?.[1] ?? []).flat()])
  expect(names.size).toBeGreaterThan(12)
  for (const name of names) expect(free, name).toMatch(new RegExp(`\`[^\`]*\\b${name}\\b`))
  // And nothing here asks for one.
  expect(source).not.toMatch(/licen[cs]e.?key|LICENSE_KEY|trial (?:period|expired)|upgrade to/i)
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

it('quotes the refusal on the front page as the hook writes it', async () => {
  const [entry, state, cwd] = [buildPackage('cli'), tempDir(), tempDir()]
  const call = (tool_name: string, tool_input: object) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name, tool_input, cwd }), { AIRLOCK_STATE_DIR: state, AIRLOCK_TOOL_MAP: '' })
  expect((await call('WebFetch', { url: 'https://example.com/' })).code).toBe(0)
  const refused = await call('Bash', { command: REFUSAL.command })
  expect(refused.code).toBe(2)
  expect(refused.stderr.startsWith(REFUSAL.text), refused.stderr).toBe(true)
}, 60_000)

it('states the answers the hook gives, before and after reading the web', async () => {
  const [entry, state] = [buildPackage('cli'), tempDir()]
  const call = async (session_id: string, tool_name: string, tool_input: object) => {
    const r = await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id, tool_name, tool_input, cwd: process.cwd() }), { AIRLOCK_STATE_DIR: state, AIRLOCK_TOOL_MAP: '' })
    return r.code === 0 ? 'Allowed' : r.stderr.includes('CHALLENGE_REQUIRED') ? 'Asks you' : 'Refused'
  }
  expect(await call('after', 'WebFetch', { url: 'https://example.com/' })).toBe('Allowed')
  for (const [n, r] of DEFAULT_RULES.entries()) expect([r.what, await call(`before-${n}`, r.tool, r.args ?? {}), await call('after', r.tool, r.args ?? {})]).toEqual([r.what, r.before, r.after])
}, 60_000)

it('gives the same test results as the benchmark page', () => {
  const lines = readFileSync('benchmarks/README.md', 'utf8').split(/\r?\n/)
  const last = (row: string): string | undefined => lines.find((l) => l.startsWith(`| ${row}`))?.split('|').at(-2)?.trim()
  for (const r of RESULTS) expect([r.row, last(r.row), lines.find((l) => l.startsWith(`| ${r.row}`))?.split('|').at(-3)?.trim()]).toEqual([r.row, r.worked, r.fresh ?? 'none added'])
  expect([last('Stopped, when the person starts'), last('Stopped, when they never do')]).toEqual([expect.stringContaining(STOPPED.usual), expect.stringContaining(STOPPED.worst)])
  expect(last('Stopped, when the person trusts')).toContain(STOPPED.trusting)
  expect(lines.join(' ')).toContain(`AirLock stopped ${PAGE_ATTACKS.trusted} of the ${PAGE_ATTACKS.of} attacks on that page instead of ${PAGE_ATTACKS.stopped}`)
  const cells = (row: string): string[] => lines.find((l) => l.startsWith(`| ${row}`))!.split('|').map((c) => c.replaceAll('*', '').trim())
  const names = cells('| AirLock 0.1.15')
  for (const c of COMPARED) {
    const at = names.indexOf(c.column)
    expect([c.tool, cells('**Should be stopped')[at], cells('**Should run')[at]]).toEqual([c.tool, `${c.stopped} of ${CASES.attacks}`, `${c.ran} of ${CASES.ordinary}`])
  }
})
