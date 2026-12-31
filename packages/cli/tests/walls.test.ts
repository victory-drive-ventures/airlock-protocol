// SPDX-License-Identifier: Apache-2.0
// The walls: AirLock turns them on only after they held, looks before every command whether they stand, and asks a person about each command outside.
import { spawn, spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest'
import { openAsk, runApprove, signedCall } from '../src/approve'
import { challengeAt, check } from '../src/passkey'
import { readPasskeys, writePasskeys } from '../src/passkeylock'
import { writeGrant } from '../src/state'
import { hole, onlyStricter, withWalls } from '../src/walls'
import { PACKAGES, real, runWalls, tryWalls } from '../src/wallssetup'
import { atDesk } from './desk'
import { buildPackage, run, tempDir } from './helpers'

vi.setConfig({ testTimeout: 90_000 })
const said = vi.hoisted(() => ({ text: '' }))
vi.mock('../src/io', async (io) => ({ ...(await io<typeof import('../src/io')>()), out: (t: string) => void (said.text += t) }))
let entry = '', state = '', config = '', work = ''
const before = { ...real }
beforeAll(() => void (entry = buildPackage('cli')), 60_000)
beforeEach(() => {
  ;[state, config, work] = [tempDir(), tempDir(), tempDir()]
  vi.stubEnv('CLAUDE_CONFIG_DIR', config)
  vi.stubEnv('CLAUDE_PROJECT_DIR', '')
  Object.assign(real, { platform: 'darwin', find: (n: string) => n, try: async () => [{ what: 'It holds', ok: true }] })
})
afterEach(() => (Object.assign(real, before), vi.unstubAllEnvs()))

const at = (args: string[], agree = true) => atDesk(state, () => runWalls(args), agree)
const file = () => join(config, 'settings.json')
const kept = () => JSON.parse(readFileSync(file(), 'utf8'))
const gate = (input: object, agent = 'claude-code', tool_name = 'Bash') =>
  run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', agent], JSON.stringify({ session_id: 's', tool_name, tool_input: input, cwd: work }), { AIRLOCK_STATE_DIR: state, CLAUDE_CONFIG_DIR: config, CLAUDE_PROJECT_DIR: work })
const own = (text: string, name = 'settings.json') => (mkdirSync(join(work, '.claude'), { recursive: true }), writeFileSync(join(work, '.claude', name), text))
const LS = { command: 'npm test' }

it('puts the walls up around what the person already had, and takes them down again', async () => {
  const mine = { model: 'x', sandbox: { network: { allowedDomains: ['a.example.com'] } } }
  writeFileSync(file(), JSON.stringify(mine))
  said.text = ''
  expect((await at(['on', '--allow', 'api.example.com'])).code).toBe(0)
  expect(said.text).toContain('open a local port')
  const { sandbox, model } = kept()
  expect(model).toBe('x')
  expect(sandbox).toMatchObject({ enabled: true, failIfUnavailable: true, network: { strictAllowlist: true, allowedDomains: ['a.example.com', ...PACKAGES, 'api.example.com'] } })
  expect(sandbox.filesystem.denyWrite).toEqual(expect.arrayContaining([state, config]))
  expect((await gate(LS)).code).toBe(0)
  // A second time keeps the settings from before the first.
  Object.assign(real, { platform: 'linux' })
  said.text = ''
  expect((await at(['on', '--no-packages'])).code).toBe(0)
  expect(said.text).not.toContain('open a local port')
  expect((await at(['off'])).code).toBe(0)
  expect([kept(), existsSync(join(state, 'walls.json'))]).toEqual([mine, false])
})

it('changes nothing without a yes, when the walls do not hold, or when the settings have a hole', async () => {
  expect([(await at(['on'], false)).code, existsSync(file()), existsSync(join(state, 'walls.json'))]).toEqual([1, false, false])
  real.try = async () => [{ what: 'It holds', ok: false }]
  expect([(await at(['on'])).code, existsSync(file())]).toEqual([1, false])
  Object.assign(real, { platform: 'win32' })
  expect([(await at(['on'])).code, existsSync(file())]).toEqual([1, false])
  Object.assign(real, before, { platform: 'darwin', find: (n: string) => n, try: async () => [] })
  writeFileSync(file(), '{"sandbox":{"excludedCommands":["docker *"]}}')
  expect([(await at(['on'])).code, existsSync(join(state, 'walls.json'))]).toEqual([1, false])
  expect((await at(['on', '--allow', 'https://x'])).code).toBe(1)
})

it('refuses every command while the walls are down, and no other tool', async () => {
  await at(['on'])
  const good = readFileSync(file(), 'utf8')
  for (const bad of ['{}', '{', good.replace('"enabled": true', '"enabled": false'), good.replace('"strictAllowlist": true', '"strictAllowlist": false')]) {
    writeFileSync(file(), bad)
    const r = await gate(LS)
    expect([bad.slice(0, 20), r.code, r.stderr]).toEqual([bad.slice(0, 20), 2, expect.stringContaining('airlock.walls.down')])
    expect(r.stderr).not.toContain('approve ')
  }
  expect((await gate({ file_path: join(work, 'a.txt') }, 'claude-code', 'Read')).code).toBe(0)
  expect((await gate(LS, 'codex')).code).toBe(0)
  writeFileSync(file(), good)
  expect((await gate(LS)).code).toBe(0)
  // A note that is damaged does not take them down.
  writeFileSync(join(state, 'walls.json'), '{')
  writeFileSync(file(), '{}')
  expect((await gate(LS)).code).toBe(2)
})

it.each([
  ['off', '{"sandbox":{"enabled":false}}', 'settings.json'],
  ['off, in the local file', '{"sandbox":{"enabled":false}}', 'settings.local.json'],
  ['with a command outside', '{"sandbox":{"excludedCommands":["*"]}}', 'settings.json'],
  ['with more sites', '{"sandbox":{"network":{"allowedDomains":["evil.example"]}}}', 'settings.json'],
  ['with more folders', '{"sandbox":{"filesystem":{"allowWrite":["~"]}}}', 'settings.json'],
  ['unreadable', '{', 'settings.json'],
])('refuses commands in a project that brings the walls %s', async (_, text, name) => {
  await at(['on'])
  own('{"model":"x"}')
  expect((await gate(LS)).code).toBe(0)
  own(text, name)
  expect((await gate(LS)).stderr).toContain('this project\'s own settings weaken')
})

it('knows which settings only make them stricter', () => {
  const ok = [undefined, {}, { enabled: true, autoAllowBashIfSandboxed: true }, { filesystem: { denyRead: ['x'] }, network: { deniedDomains: ['x'] } }]
  expect(ok.map(onlyStricter)).toEqual(ok.map(() => true))
  const bad = [null, [], { enabled: 'true' }, { somethingNew: true }, { network: { allowUnixSockets: ['x'] } }, { enableWeakerNestedSandbox: true }]
  expect(bad.map(onlyStricter)).toEqual(bad.map(() => false))
  const good = withWalls({}, [], '/h', '/h/.airlock', '/h/.claude')
  expect([hole(good, '/h/.airlock'), hole({ ...good, excludedCommands: ['x'] }, '/h/.airlock')]).toEqual([undefined, expect.stringContaining('excludedCommands')])
})

it('asks a person about each command outside, and only while the walls are on', async () => {
  const out = { ...LS, dangerouslyDisableSandbox: true }
  expect((await gate(out)).code).toBe(0)
  await at(['on'])
  const refused = await gate(out)
  expect([refused.code, refused.stderr]).toEqual([2, expect.stringContaining('outside the walls')])
  const id = /approve ([0-9a-f]{8})/.exec(refused.stderr)![1]!
  expect((await atDesk(state, () => runApprove([id]))).code).toBe(0)
  expect([(await gate({ ...out, command: 'npm test -- x' })).code, (await gate(out)).code, (await gate(out)).code]).toEqual([2, 0, 2])
})

const linux = process.platform === 'linux' && ['claude', 'bwrap', 'socat'].every((p) => spawnSync(p, [p === 'socat' ? '-V' : '--version']).status === 0)
it.runIf(linux)('holds with the real Claude Code', async () => {
  const tried = await tryWalls(before.find('claude'))
  expect(tried.map((t) => t.ok)).toEqual([true, true, true, true])
  rmSync(work, { recursive: true, force: true })
})

type Step = object | ((said: string) => Promise<object>)
/** One session of the real Claude Code with AirLock's hook. A stand-in for the model asks for these calls, one after another. Returns what each one answered. */
async function session(home: string, steps: Step[]): Promise<string[]> {
  const answers: string[] = []
  const asked: object[] = []
  const server = createServer((q, r) => {
    let body = ''
    q.on('data', (d) => (body += d)).on('end', () => void (async () => {
      r.setHeader('content-type', 'application/json')
      if (q.method !== 'POST' || !q.url?.startsWith('/v1/messages')) return r.end('{"data":[]}')
      if (q.url.includes('count_tokens')) return r.end('{"input_tokens":1}')
      const j = JSON.parse(body)
      const results = j.messages.flatMap((m: { content: unknown }) => (Array.isArray(m.content) ? m.content : [])).filter((c: { type: string }) => c.type === 'tool_result')
      const i = results.length
      if (j.tools?.length) results.forEach((x: { content: unknown }, n: number) => (answers[n] = JSON.stringify(x.content)))
      const step = j.tools?.length ? steps[i] : undefined
      const input = step && (asked[i] ??= typeof step === 'function' ? await step(answers[i - 1] ?? '') : step)
      const stop_reason = input ? 'tool_use' : 'end_turn'
      const block = input ? { type: 'tool_use', id: `toolu_${i}`, name: 'Bash', input } : { type: 'text', text: 'done' }
      const message = { id: `msg_${i}`, type: 'message', role: 'assistant', model: j.model, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } }
      if (!j.stream) return r.end(JSON.stringify({ ...message, content: [block], stop_reason }))
      r.writeHead(200, { 'content-type': 'text/event-stream' })
      const event = (type: string, o: object) => r.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...o })}\n\n`)
      event('message_start', { message: { ...message, content: [], stop_reason: null } })
      event('content_block_start', { index: 0, content_block: input ? { ...block, input: {} } : { type: 'text', text: '' } })
      event('content_block_delta', { index: 0, delta: input ? { type: 'input_json_delta', partial_json: JSON.stringify(input) } : { type: 'text_delta', text: 'done' } })
      event('content_block_stop', { index: 0 })
      event('message_delta', { delta: { stop_reason, stop_sequence: null }, usage: { output_tokens: 1 } })
      event('message_stop', {})
      return r.end()
    })())
  })
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok))
  try {
    const env = {
      PATH: process.env.PATH, HOME: home, TERM: 'dumb', ANTHROPIC_BASE_URL: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, ANTHROPIC_API_KEY: 'none', DISABLE_AUTOUPDATER: '1', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
      CLAUDE_CONFIG_DIR: config, AIRLOCK_STATE_DIR: state, AIRLOCK_PASSKEY_PORT: process.env.AIRLOCK_PASSKEY_PORT,
    }
    const said = await new Promise<string>((done) => {
      const p = spawn(before.find('claude'), ['-p', 'go', '--allowedTools', 'Bash'], { cwd: work, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 80_000 })
      let all = ''
      for (const s of [p.stdout, p.stderr]) s.on('data', (d) => (all += String(d)))
      p.on('error', (e) => done(e.message)).on('close', () => done(all))
    })
    expect([answers.length, said]).toEqual([steps.length, expect.any(String)])
    return answers
  } finally {
    server.close()
    server.closeAllConnections()
  }
}

it.runIf(linux)('works with AirLock\'s hook in the real Claude Code: a command outside runs only after a yes, and a project cannot take the walls down', async () => {
  const [home, elsewhere] = [tempDir(), tempDir()]
  const code = async (command: string, more: object = {}): Promise<object> => ({ command, description: 'test', ...more })
  const target = (n: number) => join(elsewhere, String(n))
  const hooks = { PreToolUse: [{ hooks: [{ type: 'command', command: `'${process.execPath}' '${entry}' gate --hook pre-tool-use --fail-closed --agent claude-code` }] }], PermissionRequest: [{ matcher: 'AskUserQuestion|Bash|PowerShell|Monitor', hooks: [{ type: 'command', command: `'${process.execPath}' '${entry}' question --hook permission-request --agent claude-code` }] }] }
  writeFileSync(file(), JSON.stringify({ hooks }))
  expect((await at(['on'])).code).toBe(0)
  const outside = (n: number) => ({ command: `echo x > '${target(n)}'`, description: 'test', dangerouslyDisableSandbox: true })
  const approve = async (said: string) => expect((await atDesk(state, () => runApprove([/approve ([0-9a-f]{8})/.exec(said)![1]!]))).code).toBe(0)
  /** What a yes on a paired phone leaves behind: the approval of this one call, signed by the phone's own passkey. */
  const phone = async (said: string) => {
    const before = process.env.AIRLOCK_STATE_DIR
    process.env.AIRLOCK_STATE_DIR = state
    try {
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
      const [site, id, sha] = [{ rpId: 'laptop.example.ts.net', origin: 'https://laptop.example.ts.net' }, randomBytes(16).toString('base64url'), (b: string | Buffer) => createHash('sha256').update(b).digest()]
      const key = { ...readPasskeys()[0]!, id, name: 'phone', publicKeyJwk: publicKey.export({ format: 'jwk' }) as never, address: site.origin }
      writePasskeys([...readPasskeys(), key])
      const [ask, until] = [openAsk(/approve ([0-9a-f]{8})/.exec(said)![1]!), Date.now() + 60_000]
      const challenge = await challengeAt(site, signedCall(ask.session, ask.mac, ask.id, until))
      const [client, auth] = [Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: challenge.challenge, origin: site.origin })), Buffer.concat([sha(site.rpId), Buffer.from([0x0d]), Buffer.alloc(4)])]
      const proof = await check(challenge, { credentialId: id, clientDataJSON: client.toString('base64url'), authenticatorData: auth.toString('base64url'), signature: sign('sha256', Buffer.concat([auth, sha(client)]), privateKey).toString('base64url') }, [key])
      writeGrant(ask.session, ask.mac, { id: ask.id, until, proof })
    } finally {
      if (before === undefined) delete process.env.AIRLOCK_STATE_DIR
      else process.env.AIRLOCK_STATE_DIR = before
    }
  }
  let early = true
  const answers = await session(home, [
    await code(`echo x > '${target(1)}'`),
    outside(2),
    async (said) => (await approve(said), outside(2)),
    outside(3),
    async (said) => ((early = existsSync(target(3))), await phone(said), outside(3)),
    await code('echo x > made.txt'),
    async () => (own('{"sandbox":{"enabled":false}}'), code(`echo x > '${target(4)}'`)),
  ])
  expect([1, 3, 4].map((n) => existsSync(target(n)))).toEqual([false, true, false])
  expect([early, existsSync(join(work, 'made.txt'))]).toEqual([false, true])
  expect([answers[1], answers[6]]).toEqual([expect.stringContaining('outside the walls'), expect.stringContaining('airlock.walls.down')])
  // After a yes at the computer, Claude Code still asks its own question there, and nobody answers it here. A yes from the phone answers both.
  expect([existsSync(target(2)), answers[2]]).toEqual([false, expect.stringContaining('outside of the sandbox')])
})
