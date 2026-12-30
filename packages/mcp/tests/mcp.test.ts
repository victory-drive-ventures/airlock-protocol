// SPDX-License-Identifier: Apache-2.0
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { buildPackage, run, tempDir } from '../../cli/tests/helpers'

const VERSION = '2026-07-28'
const TOKEN = 'test-only-'.repeat(4)
const env = () => ({ AIRLOCK_STATE_DIR: tempDir(), AIRLOCK_FAIL_CLOSED: 'true', AIRLOCK_TOOL_MAP: '', AIRLOCK_POLICY_WASM: '' })
vi.setConfig({ testTimeout: 30_000 })
let entry: string
beforeAll(() => {
  entry = buildPackage('mcp')
}, 60_000)

const rpc = (id: number, method: string, params: object = {}) => ({ jsonrpc: '2.0', id, method, params: { _meta: { 'io.modelcontextprotocol/protocolVersion': VERSION }, ...params } })
const check = (id: number, tool_name: string) => rpc(id, 'tools/call', { name: 'airlock_check', arguments: { tool_name, tool_input: {}, session_id: 's' } })

describe('@victorydriveventures/airlock-mcp --stdio', () => {
  it('answers discovery, the legacy handshake, tools and errors; stays silent on notifications', async () => {
    const lines = [
      JSON.stringify(rpc(1, 'server/discover')),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'initialize', params: { protocolVersion: '2025-06-18' } }),
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      JSON.stringify(rpc(3, 'tools/list')),
      JSON.stringify(check(4, 'Read')),
      JSON.stringify(check(5, 'no_such_tool')),
      JSON.stringify(rpc(6, 'tools/call', { name: 'other' })),
      JSON.stringify(rpc(7, 'nope')),
      '{bad',
      JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2099-01-01' } } }),
    ]
    const r = await run(entry, ['--stdio'], lines.join('\n') + '\n', env())
    expect(r.code).toBe(0)
    const m = r.stdout.trim().split('\n').map((l) => JSON.parse(l))
    expect(m).toHaveLength(9)
    expect(m[0].result).toMatchObject({ resultType: 'complete', supportedVersions: [VERSION], cacheScope: 'public' })
    expect(m[1].result.protocolVersion).toBe('2025-06-18')
    expect(m[2].result.tools.map((t: { name: string }) => t.name)).toEqual(['airlock_check', 'airlock_ledger_verify', 'airlock_wait'])
    expect(m[3].result.structuredContent.status).toBe('ALLOW')
    expect(m[3].result._meta.airlock.receipt_id).toMatch(/^[0-9a-f]{64}$/)
    expect(m[4].error).toMatchObject({ code: -32001, data: { status: 'DENY', receipt: { dec: 'D' } } })
    expect(m.slice(5).map((x) => x.error.code)).toEqual([-32602, -32601, -32700, -32022])
  })

  it('waits for a person without holding up other requests, and says what they answered', async () => {
    const e = env()
    const ask = (id: string, more: object) => writeFileSync(join(e.AIRLOCK_STATE_DIR, 'asks', `${id}.json`), JSON.stringify({ id, session: 's', mac: 'm', tool: 'Bash', text: '{}', at: Date.now(), ...more }))
    mkdirSync(join(e.AIRLOCK_STATE_DIR, 'asks'))
    ask('aaaaaaaa', {})
    ask('bbbbbbbb', { used: true, denied: true })
    const wait = (id: number, code: string) => JSON.stringify(rpc(id, 'tools/call', { name: 'airlock_wait', arguments: { code } }))
    setTimeout(() => ask('aaaaaaaa', { used: true }), 4000)
    const r = await run(entry, ['--stdio'], [wait(1, 'aaaaaaaa'), wait(2, 'bbbbbbbb'), wait(3, 'cccccccc'), wait(4, '../x'), JSON.stringify(rpc(5, 'ping'))].join('\n') + '\n', e)
    const m = r.stdout.trim().split('\n').map((l) => JSON.parse(l))
    expect(m.at(-1).id).toBe(1)
    const by = Object.fromEntries(m.map((x) => [x.id, x.error?.code ?? x.result.structuredContent?.answer ?? 'ok']))
    expect(by).toEqual({ 1: 'approved', 2: 'denied', 3: 'unknown', 4: -32602, 5: 'ok' })
  })

  it('serves the shared gate and receipt commands from the same entrypoint', async () => {
    const e = env()
    const gate = ['gate', '--hook', 'pre-tool-use', '--fail-closed']
    expect((await run(entry, gate, '{"tool_name":"Read","tool_input":{},"session_id":"s"}', e)).code).toBe(0)
    expect((await run(entry, gate, '{"tool_name":"nope","tool_input":{},"session_id":"s"}', e)).code).toBe(2)
    expect((await run(entry, ['receipt', 'seal', '--ledger', 'opfs'], '', e)).stdout).toMatch(/^[0-9a-f]{64}\n$/)
  })

  it('refuses to start on bad arguments or without an HTTP token', async () => {
    const e = env()
    const codes = await Promise.all([[], ['--stdio', '--http', '0'], ['--http', '0'], ['--stdio', '--x']].map((a) => run(entry, a, '', { ...e, AIRLOCK_HTTP_TOKEN: 'short' })))
    expect(codes.map((r) => r.code)).toEqual([2, 2, 2, 2])
  })
})

describe('@victorydriveventures/airlock-mcp --http', () => {
  let child: ChildProcess
  let url: string
  beforeAll(async () => {
    child = spawn(process.execPath, [entry, '--http', '0'], { env: { ...process.env, ...env(), AIRLOCK_HTTP_TOKEN: TOKEN } })
    url = await new Promise((resolve, reject) => {
      let text = ''
      child.stderr!.on('data', (d) => {
        text += d
        const m = /http:\/\/\S+/.exec(text)
        if (m) resolve(m[0])
      })
      child.on('exit', () => reject(new Error(text)))
    })
  })
  afterAll(() => void child.kill())

  const post = (body: object, headers: Record<string, string> = {}) => {
    const b = body as { method: string; params?: { name?: string } }
    return fetch(url, { method: 'POST', body: JSON.stringify(body), headers: { authorization: `Bearer ${TOKEN}`, 'mcp-protocol-version': VERSION, 'mcp-method': b.method, ...(b.params?.name ? { 'mcp-name': b.params.name } : {}), ...headers } })
  }

  it('challenges a missing or wrong token with 401 and a signed receipt', async () => {
    for (const authorization of ['', 'Bearer wrong']) {
      const r = await post(check(1, 'Read'), { authorization })
      expect(r.status).toBe(401)
      expect(r.headers.get('www-authenticate')).toMatch(/^Airlock realm="airlock", scheme="Bearer", nonce="[\w-]{22}"/)
      expect(r.headers.get('airlock-decision')).toBe('CHALLENGE_REQUIRED')
      expect((await r.json()).error).toMatchObject({ code: -32001, data: { status: 'CHALLENGE_REQUIRED', receipt: { dec: 'C' } } })
    }
  })

  it('serves authenticated calls', async () => {
    expect((await (await post(check(1, 'Read'))).json()).result.structuredContent.allow).toBe(true)
    expect((await (await post(check(1, 'nope'))).json()).error.code).toBe(-32001)
    expect((await post({ jsonrpc: '2.0', method: 'notifications/x' })).status).toBe(202)
  })

  it('rejects foreign origins, header mismatches, old versions, GET and unknown methods', async () => {
    expect((await post(check(1, 'Read'), { origin: 'https://evil.example' })).status).toBe(403)
    const bad = async (h: Record<string, string>) => {
      const r = await post(check(1, 'Read'), h)
      return [r.status, (await r.json()).error.code]
    }
    expect(await bad({ 'mcp-name': 'other' })).toEqual([400, -32020])
    expect(await bad({ 'mcp-method': 'tools/list' })).toEqual([400, -32020])
    expect(await bad({ 'mcp-protocol-version': '2025-06-18' })).toEqual([400, -32022])
    expect((await fetch(url, { headers: { authorization: `Bearer ${TOKEN}` } })).status).toBe(405)
    expect((await post(rpc(1, 'nope'))).status).toBe(404)
    expect((await post(rpc(1, 'initialize'))).status).toBe(404)
  })
})
