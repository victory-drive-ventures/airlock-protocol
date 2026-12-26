// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'
import { loadPolicy } from '@open-policy-agent/opa-wasm'
import type { Decision, PolicyInput } from './airlock'
import { mappingToInput, parseMcpInput, toProxyMap, validateToolMap } from './mcpImport'
import { SERVICES, allTools, decideInOrder, serviceMapping, servicesConfig } from './services'

it('the examples decide every tool as the directory does, before and after outside content', async () => {
  const policy = await loadPolicy(readFileSync(fileURLToPath(new URL('../../public/policy.wasm', import.meta.url))))
  const decide = (input: PolicyInput) => (policy.evaluate(input) as Array<{ result: Decision }>)[0].result
  const parsed = parseMcpInput(servicesConfig(SERVICES))
  expect(parsed.errors).toEqual([])
  expect(parsed.servers.map((s) => s.name)).toEqual(SERVICES.map((s) => s.id))
  for (const s of SERVICES) {
    const tools = parsed.tools.filter((t) => t.server === s.id)
    expect(tools.map((t) => t.name)).toEqual(allTools(s).map((t) => t.name))
    for (const readOutside of [false, true]) {
      const rows = tools.map((tool) => ({ tool, mapping: serviceMapping(s, tool.name, readOutside) }))
      expect(validateToolMap(toProxyMap(rows)), s.id).toEqual([])
      const first = readOutside ? s.tools.outside[0] : undefined
      if (readOutside && !first) continue
      const wrong = rows.filter(({ tool, mapping }) => decide(mappingToInput(mapping)).status !== decideInOrder(s, first ? [first, tool.name] : [tool.name], decide).at(-1)!.decision!.status)
      expect(wrong.map((r) => r.tool.name), s.id).toEqual([])
    }
  }
  // A tool the service adds later is refused.
  expect(decide(mappingToInput(serviceMapping(SERVICES[0]!, 'new_tool', false))).status).toBe('DENY')
})
