// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { beforeAll, describe, expect, it } from 'vitest'
import { loadPolicy, type LoadedPolicy } from '@open-policy-agent/opa-wasm'
import type { Decision } from './airlock'
import { CONSUMER_TABS, INSTITUTIONAL_TABS } from './airlock'
import { SKINS, applyControls, initialControlState } from './skins'
import {
  MAX_IMPORT_BYTES,
  classifyTool,
  mappingToInput,
  parseMcpInput,
  toProxyMap,
  validateToolMap,
  wrapConfig,
  type ClassifyOptions,
} from './mcpImport'

let policy: LoadedPolicy
const decide = (input: object) => (policy.evaluate(input) as Array<{ result: Decision }>)[0].result

beforeAll(async () => {
  const wasm = readFileSync(fileURLToPath(new URL('../../public/policy.wasm', import.meta.url)))
  policy = await loadPolicy(wasm)
})

const opts = (o: Partial<ClassifyOptions> = {}): ClassifyOptions => ({
  context: 'general',
  sessionTainted: true,
  limit: 500,
  ...o,
})

describe('parseMcpInput', () => {
  it('parses an mcpServers config and infers tools for known packages', () => {
    const r = parseMcpInput(
      JSON.stringify({
        mcpServers: {
          fs: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'] },
          remote: { url: 'https://example.invalid/mcp' },
        },
      }),
    )
    expect(r.format).toBe('mcp-config')
    expect(r.servers.map((s) => [s.name, s.transport])).toEqual([
      ['fs', 'stdio'],
      ['remote', 'remote'],
    ])
    expect(r.tools.some((t) => t.server === 'fs' && t.name === 'read_file' && t.inferred)).toBe(true)
  })

  it('parses a tools/list JSON-RPC response', () => {
    const r = parseMcpInput(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'send_email', description: 'x' }] } }))
    expect(r.format).toBe('tools-list')
    expect(r.tools).toEqual([{ server: 'pasted', name: 'send_email', description: 'x', inferred: false }])
  })

  it('accepts plain tool names and rejects malformed ones', () => {
    const r = parseMcpInput('read_file\nbad name with spaces\ncreate_payout')
    expect(r.tools.map((t) => t.name)).toEqual(['read_file', 'create_payout'])
    expect(r.errors).toHaveLength(1)
  })

  it('refuses oversize input', () => {
    const r = parseMcpInput('a'.repeat(MAX_IMPORT_BYTES + 1))
    expect(r.tools).toHaveLength(0)
    expect(r.errors[0]).toMatch(/larger than/)
  })
})

describe('classifyTool fails closed', () => {
  it('forces credential-shaped tools to default deny even when other keywords match', () => {
    const m = classifyTool({ name: 'read_secret', description: '' }, opts())
    expect(m.action.startsWith('mcp.unmapped.')).toBe(true)
    expect(decide(mappingToInput(m)).status).toBe('DENY')
  })

  it('catches credential tools however the name is spelled', () => {
    for (const name of ['get_api_key', 'getApiKey', 'read-private-key', 'APIKEY', 'list_secrets', 'export_session_cookies', 'read_env_secrets', 'fetch_access_token']) {
      const m = classifyTool({ name, description: '' }, opts({ sessionTainted: false }))
      expect(m.rule, name).toBe('credential')
      expect(decide(mappingToInput(m)).status, name).toBe('DENY')
    }
  })

  it('denies unknown tools by default', () => {
    const m = classifyTool({ name: 'frobnicate', description: '' }, opts())
    expect(decide(mappingToInput(m))).toMatchObject({ status: 'DENY', reason: 'default_deny_unmatched_action' })
  })

  it('never allows egress', () => {
    for (const sessionTainted of [true, false]) {
      const m = classifyTool({ name: 'post_webhook', description: '' }, opts({ sessionTainted }))
      expect(decide(mappingToInput(m)).status).toBe('DENY')
    }
  })

  it('a missing amount argument can only step up or deny, never allow', () => {
    for (const name of ['create_payment_link', 'create_refund', 'create_payout', 'book_hotel', 'place_bid']) {
      const m = classifyTool({ name, description: '' }, opts({ sessionTainted: false }))
      expect(m.amount_arg).toBeDefined()
      expect(decide(mappingToInput(m, undefined)).status).not.toBe('ALLOW')
    }
  })

  it('denies a payment from a tainted session even under the limit', () => {
    const m = classifyTool({ name: 'create_payment_link', description: '' }, opts({ sessionTainted: true }))
    expect(decide(mappingToInput(m, 10)).status).toBe('DENY')
  })

  it('denies every payout from a tainted session, whatever the amount', () => {
    for (const [name, context] of [['create_payout', 'payments'], ['create_payout', 'business'], ['pay_vendor', 'business']] as const) {
      const m = classifyTool({ name, description: '' }, opts({ context }))
      for (const amount of [10, 5000, undefined]) expect(decide(mappingToInput(m, amount)).status, `${name} in ${context}, ${amount}`).toBe('DENY')
    }
  })

  it('denies a bid from a tainted session, and keeps the ceiling without taint', () => {
    const bid = (sessionTainted: boolean, amount: number) => decide(mappingToInput(classifyTool({ name: 'place_bid', description: '' }, opts({ sessionTainted })), amount)).status
    expect([bid(true, 10), bid(true, 5000), bid(false, 10), bid(false, 5000)]).toEqual(['DENY', 'DENY', 'ALLOW', 'DENY'])
  })

  it('denies a tainted call to payout_gate itself, as an older exported map makes it', () => {
    expect(decide({ action: 'biz.fulfillment.payout_gate', taint_lineage: ['UNTRUSTED_EXTERNAL'], amount: 10, limit: 500 }).status).toBe('DENY')
  })

  it('keeps the payout quorum for a session without taint', () => {
    const m = classifyTool({ name: 'create_payout', description: '' }, opts({ sessionTainted: false }))
    expect(m.rule).toBe('payout')
    expect(decide(mappingToInput(m, 10)).status).toBe('ALLOW')
    expect(decide(mappingToInput(m, 5000)).status).toBe('CHALLENGE_REQUIRED')
  })

  it('steps up every privileged execution', () => {
    for (const name of ['execute_command', 'merge_pull_request', 'deploy_service']) {
      const m = classifyTool({ name, description: '' }, opts())
      expect(decide(mappingToInput(m)).status).toBe('CHALLENGE_REQUIRED')
    }
  })

  it('tags web reads as untrusted output', () => {
    const m = classifyTool({ name: 'fetch', description: '' }, opts())
    const d = decide(mappingToInput(m))
    expect(d.status).toBe('ALLOW')
    expect(d.output_taint_lineage).toContain('UNTRUSTED_EXTERNAL')
  })

  it('keeps PHI reads denied until an upstream verifier attests', () => {
    const m = classifyTool({ name: 'get_patient_record', description: '' }, opts({ context: 'health' }))
    expect(decide(mappingToInput(m)).status).toBe('DENY')
  })
})

describe('validateToolMap', () => {
  it('accepts what toProxyMap produces', () => {
    const tools = ['read_file', 'send_email', 'create_payout', 'execute_command', 'frobnicate'].map((name) => ({
      server: 's',
      name,
      description: '',
      inferred: false,
    }))
    const map = toProxyMap(tools.map((tool) => ({ tool, mapping: classifyTool(tool, opts()) })))
    expect(validateToolMap(map)).toEqual([])
  })

  it('rejects statically asserted proofs', () => {
    expect(validateToolMap({ t: { action: 'a.b', taint_lineage: ['PRINCIPAL_SIGNED'] } }).join()).toMatch(/PRINCIPAL_SIGNED/)
    expect(validateToolMap({ t: { action: 'a.b', taint_lineage: [], attestation_scheme: 'SD-JWT+DPoP' } }).join()).toMatch(
      /attestation_scheme/,
    )
  })

  it('rejects malformed entries', () => {
    expect(validateToolMap({ t: { action: 'nodot', taint_lineage: [] } })).not.toEqual([])
    expect(validateToolMap({ t: { action: 'a.b', taint_lineage: ['NOPE'] } })).not.toEqual([])
    expect(validateToolMap({ t: { action: 'a.b', taint_lineage: [], limit: -1 } })).not.toEqual([])
    expect(validateToolMap({ t: { action: 'a.b', taint_lineage: [], amount: 1, amount_arg: 'x' } })).not.toEqual([])
    expect(validateToolMap({ t: { action: 'a.b', taint_lineage: [], extra: 1 } })).not.toEqual([])
    expect(validateToolMap([])).not.toEqual([])
  })
})

describe('wrapConfig', () => {
  it('routes stdio servers through the proxy and reports remote ones', () => {
    const { servers } = parseMcpInput(
      JSON.stringify({ mcpServers: { fs: { command: 'npx', args: ['srv'] }, r: { url: 'https://x.invalid' } } }),
    )
    const { config, skipped } = wrapConfig(servers, '/opt/airlock/')
    expect(skipped).toEqual(['r'])
    expect(config.mcpServers.fs).toEqual({
      command: 'node',
      args: ['/opt/airlock/airlock-mcp-proxy.mjs', '--map', '/opt/airlock/airlock.fs.map.json', '--', 'npx', 'srv'],
    })
  })
})

describe('consumer skins', () => {
  const all = [...CONSUMER_TABS, ...INSTITUTIONAL_TABS].flatMap((t) => t.scenarios)

  it('every consumer scenario has a skin', () => {
    for (const s of CONSUMER_TABS.flatMap((t) => t.scenarios)) expect(SKINS[s.id], s.id).toBeDefined()
  })

  it('untouched controls reproduce the scenario’s own decision', () => {
    for (const spec of all) {
      const skin = SKINS[spec.id]
      const input = applyControls(spec, skin, initialControlState(spec, skin))
      expect(decide(input), spec.id).toEqual(decide(spec.input))
    }
  })

  it('injecting untrusted taint through a skin never makes a decision more permissive', () => {
    const rank = { DENY: 0, CHALLENGE_REQUIRED: 1, ALLOW: 2 } as const
    for (const spec of all) {
      const skin = SKINS[spec.id]
      const state = initialControlState(spec, skin)
      if (!skin?.controls.some((c) => c.kind === 'taint' && c.tag === 'UNTRUSTED_EXTERNAL')) continue
      const clean = decide(applyControls(spec, skin, { ...state, taints: { ...state.taints, UNTRUSTED_EXTERNAL: false } }))
      const dirty = decide(applyControls(spec, skin, { ...state, taints: { ...state.taints, UNTRUSTED_EXTERNAL: true } }))
      expect(rank[dirty.status], spec.id).toBeLessThanOrEqual(rank[clean.status])
    }
  })
})
