// SPDX-License-Identifier: Apache-2.0
import { existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { openAsk, runApprove, runWeb, show } from '../src/approve'
import { runTrust } from '../src/trust'
import { buildPackage, run, tempDir } from './helpers'

vi.setConfig({ testTimeout: 60_000 })
let entry = ''
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)

function world() {
  const dir = tempDir()
  const env = { AIRLOCK_STATE_DIR: dir, AIRLOCK_FAIL_CLOSED: 'true', AIRLOCK_TOOL_MAP: '', AIRLOCK_POLICY_WASM: '', AIRLOCK_GATE_TIMEOUT_MS: '30000' }
  const gate = (tool_name: string, tool_input: object = {}, more: object = {}, args: string[] = []) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code', ...args], JSON.stringify({ session_id: 's', tool_name, tool_input, ...more }), env)
  const cli = (...args: string[]) => run(entry, args, '', env)
  return {
    dir, gate, cli,
    observe: (tool_name: string, tool_input: object, tool_response: unknown, tool_use_id: string) => run(entry, ['observe', '--hook', 'post-tool-use', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name, tool_input, tool_response, tool_use_id, hook_event_name: 'PostToolUse' }), env),
    entries: async () => {
      const sealed = await cli('receipt', 'seal', '--ledger', 'opfs')
      expect([sealed.code, sealed.stderr]).toEqual([0, ''])
      return readFileSync(join(dir, 'ledger/airlock-ledger.ndjson'), 'utf8').trim().split('\n').map((l) => JSON.parse(l).unmapped)
    },
  }
}
const codeIn = (text: string) => /airlock-mcp approve ([0-9a-f]{8})/.exec(text)![1]!

/** Runs a command in this process as if a person sat at a terminal and typed `answers`. */
async function person(dir: string, command: () => Promise<number>, ...answers: string[]): Promise<{ code: number; text: string }> {
  const before = { stdin: Object.getOwnPropertyDescriptor(process, 'stdin')!, out: process.stdout.isTTY, dir: process.env.AIRLOCK_STATE_DIR }
  const input = Object.assign(new PassThrough(), { isTTY: true })
  let text = ''
  // The command's own text goes straight to the file descriptor; the questions come through here.
  const write = vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    text += String(chunk)
    if (/type [^\n]*: $|to read them: $/i.test(String(chunk)) && answers.length) setImmediate(() => input.write(`${answers.shift()}\n`))
    return true
  })
  Object.defineProperty(process, 'stdin', { value: input, configurable: true })
  process.stdout.isTTY = true
  process.env.AIRLOCK_STATE_DIR = dir
  try {
    return { code: await command(), text }
  } finally {
    write.mockRestore()
    Object.defineProperty(process, 'stdin', before.stdin)
    process.stdout.isTTY = before.out
    if (before.dir === undefined) delete process.env.AIRLOCK_STATE_DIR
    else process.env.AIRLOCK_STATE_DIR = before.dir
  }
}
afterEach(() => vi.restoreAllMocks())

describe('a code that was used', () => {
  it.each([['approve', runApprove], ['trust', runTrust]] as const)('after %s it still unlocks the session, and answers nothing else', async (_, command) => {
    const w = world()
    const page = { url: 'https://docs.example.com/a' }
    expect((await w.gate('WebFetch', page)).code).toBe(0)
    const secret = 'echo kept-nowhere > y'
    const id = codeIn((await w.gate('Bash', { command: secret })).stderr)
    expect((await person(w.dir, () => command([id]), id)).code).toBe(0)
    expect((await w.gate('Bash', { command: secret })).code).toBe(0)
    // The arguments are gone, and only the session is left.
    expect(readFileSync(join(w.dir, 'asks', `${id}.json`), 'utf8')).not.toContain('kept-nowhere')
    for (const again of [runApprove, runTrust]) expect((await person(w.dir, () => again([id]), id)).code).toBe(1)
    await person(w.dir, async () => {
      expect(() => openAsk(id)).toThrow(/has been used already.*session reset/)
      expect(() => openAsk('00000000')).toThrow(/no refused call.*try again/)
      return 0
    })
    const done = await w.cli('session', 'reset', id)
    expect([done.code, done.stdout]).toEqual([0, expect.stringContaining('Unlocked')])
    expect((await w.gate('Bash', { command: 'echo other > z' })).code).toBe(0)
    // Refused again, the same call can be answered again.
    expect((await w.gate('WebFetch', page)).code).toBe(0)
    if (command === runApprove) {
      expect(codeIn((await w.gate('Bash', { command: secret })).stderr)).toBe(id)
      expect((await person(w.dir, () => runApprove([id]), id)).code).toBe(0)
      expect((await w.gate('Bash', { command: secret })).code).toBe(0)
    }
  })
})

describe('content of a call', () => {
  it('a download in a shell command marks the session, and the receipt says why', async () => {
    const w = world()
    expect((await w.gate('Bash', { command: 'curl https://example.com' })).code).toBe(0)
    expect((await w.gate('Bash', { command: 'ls' })).code).toBe(2)
    const [first, second] = await w.entries()
    expect(first.context.content).toBe('downloads')
    expect(second.context.content).toBeUndefined()
    expect((await w.cli('receipt', 'replay', '1')).code).toBe(0)
  })

  it('a file on another computer does the same, and is refused after outside content', async () => {
    const w = world()
    const read = () => w.gate('Read', { file_path: '\\\\files.example\\share\\x' })
    expect((await read()).code).toBe(0)
    expect((await w.gate('Bash', { command: 'ls' })).code).toBe(2)
    expect((await read()).stderr).toContain('post_webhook.deny')
    expect((await w.entries()).map((u) => u.context.content)).toEqual(['network_path', undefined, 'network_path'])
    for (const n of ['1', '3']) expect((await w.cli('receipt', 'replay', n)).code).toBe(0)
  })

  it('after outside content, only known addresses open, and a refusal is the policy\'s own', async () => {
    const w = world()
    const page = { url: 'https://a.com/page', prompt: 'p' }
    expect((await w.gate('WebFetch', page)).code).toBe(0)
    // The same address again says nothing new.
    expect((await w.gate('WebFetch', page)).code).toBe(0)
    const leak = await w.gate('WebFetch', { url: 'https://a.com/page?d=secret', prompt: 'p' })
    expect(leak.code).toBe(2)
    expect(leak.stderr).toContain('[airlock.mcp.network.post_webhook.deny]')
    expect(leak.stderr).toContain('can carry data out')
    // A search still works, and what it returned can be opened.
    const search = { query: 'vitest shards' }
    expect((await w.gate('WebSearch', search, { tool_use_id: 'q1' })).code).toBe(0)
    expect((await w.gate('WebFetch', { url: 'https://b.com/found' })).code).toBe(2)
    await w.observe('WebSearch', search, { results: [{ content: [{ url: 'https://b.com/found' }] }] }, 'q1')
    expect((await w.gate('WebFetch', { url: 'https://b.com/found' })).code).toBe(0)
    // Never from a call the gate did not allow.
    await w.observe('WebSearch', search, { results: [{ url: 'https://c.com/' }] }, 'never-checked')
    expect((await w.gate('WebFetch', { url: 'https://c.com/' })).code).toBe(2)
    const all = await w.entries()
    const n = all.findIndex((u) => u.receipt.action === 'mcp.network.post_webhook') + 1
    expect(all[n - 1].context.content).toBe('sends_address')
    const replay = await w.cli('receipt', 'replay', String(n))
    expect([replay.code, replay.stdout]).toEqual([0, expect.stringContaining('the web address could carry data out')])
    // The addresses themselves are kept nowhere but in the refused call that waits for a person.
    expect(JSON.stringify(all)).not.toMatch(/a\.com|b\.com/)
  })

  it.each([
    ['devin', 'web_search', 'webfetch', (id: string, tool: string, input: object, result?: string) => ({ session_id: 's', tool_name: tool, tool_input: input, tool_use_id: id, ...(result && { hook_event_name: 'PostToolUse', tool_response: { success: true, output: `## 1. T\nURL: ${result}\n`, error: null } }) })],
    ['grok-build', 'web_search', 'web_fetch', (id: string, tool: string, input: object, result?: string) => ({ session_id: 's', tool_name: tool, tool_input: input, tool_use_id: `${id}\nfc_0`, ...(result && { hook_event_name: 'PostToolUse', tool_response: { success: { references: [{ title: 'Web search results', chunk: `Links:\n1. [T](${result})\n\nText` }] } } }) })],
    ['antigravity', 'search_web', 'read_url_content', (id: string, tool: string, input: object, result?: string) => ({ conversationId: 'c', rootConversationId: 'c', toolCall: { id, name: tool, args: input }, ...(result && { hookEventName: 'PostToolUse', error: '', result: `[1] [t](${result})` }) })],
  ] as const)('%s: a page that a search returned can be opened without an approval', async (agent, search, open, payload) => {
    const env = { AIRLOCK_STATE_DIR: tempDir(), AIRLOCK_TOOL_MAP: '', AIRLOCK_POLICY_WASM: '', AIRLOCK_GATE_TIMEOUT_MS: '30000' }
    const call = (args: string[], v: object) => run(entry, [...args, '--agent', agent], JSON.stringify(v), env)
    const gate = (v: object) => call(['gate', '--hook', 'pre-tool-use', '--fail-closed'], v)
    const observe = (v: object) => call(['observe', '--hook', 'post-tool-use'], v)
    const url = agent === 'antigravity' ? 'https://vertexaisearch.cloud.google.com/grounding-api-redirect/AbC-1_=' : 'https://b.com/found'
    expect((await gate(payload('1', search, { query: 'q' }))).code).toBe(0)
    expect((await gate(payload('2', open, { url }))).code).toBe(2)
    // Not for a call that nobody checked.
    await observe(payload('9', search, { query: 'q' }, url))
    expect((await gate(payload('3', open, { url }))).code).toBe(2)
    const seen = await observe(payload('1', search, { query: 'q' }, url))
    expect([seen.code, seen.stdout.trim(), seen.stderr]).toEqual([0, agent === 'antigravity' ? '{}' : '', ''])
    expect((await gate(payload('4', open, { url }))).code).toBe(0)
    // In these apps other tools run without this hook, so it says nothing about them.
    expect((await observe(payload('5', open, { url }, url))).stdout.trim()).toBe(agent === 'antigravity' ? '{}' : '')
  })

  it('a script the agent wrote cannot do unnoticed what a command may not', async () => {
    const w = world()
    const project = tempDir()
    writeFileSync(join(project, 'get.py'), 'import requests\nprint(requests.get(url).text)')
    const more = { cwd: project }
    expect((await w.gate('Bash', { command: 'python get.py' }, more)).code).toBe(0)
    expect((await w.gate('Bash', { command: 'npm test' }, more)).code).toBe(0)
    expect((await w.gate('Write', { file_path: 'get.py', content: 'x' }, more)).code).toBe(0)
    expect((await w.gate('Bash', { command: 'python ./get.py' }, more)).code).toBe(0)
    expect((await w.gate('Bash', { command: 'npm test' }, more)).code).toBe(2)
  })

  it('lets nobody but a person change AirLock, also in a clean session', async () => {
    const w = world()
    const r = await w.gate('Bash', { command: 'npx @victorydriveventures/airlock-mcp approve 1234abcd' })
    expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('only a person may do')])
    expect(r.stderr).not.toMatch(/airlock-mcp approve [0-9a-f]/)
    expect((await w.gate('Write', { file_path: join(w.dir, 'web-hosts.json'), content: '[]' })).code).toBe(2)
    for (const args of [['approve', '1234abcd'], ['web', 'allow', 'example.com']]) expect((await w.cli(...args)).stderr).toContain('in a terminal')
  })
})

describe('airlock approve', () => {
  const lock = async (w: ReturnType<typeof world>) => expect((await w.gate('WebFetch', { url: 'https://a.com' })).code).toBe(0)

  it('allows one exact call, once, and says so in the receipt', async () => {
    const w = world()
    await lock(w)
    const deploy = { command: 'npm run deploy -- staging' }
    const code = codeIn((await w.gate('Bash', deploy)).stderr)
    expect((await person(w.dir, () => runApprove([code]), 'yes')).code).toBe(1)
    expect((await w.gate('Bash', deploy)).code).toBe(2)
    expect((await person(w.dir, () => runApprove([code]), code)).code).toBe(0)
    expect((await w.gate('Bash', { command: 'npm run deploy -- production' })).code).toBe(2)
    expect((await w.gate('Bash', deploy, { session_id: 'other' })).code).toBe(0) // a clean session needs no approval, and does not use it up
    expect((await w.gate('Bash', deploy)).code).toBe(0)
    expect((await w.gate('Bash', deploy)).code).toBe(2)
    const all = await w.entries()
    const n = all.findIndex((u) => u.context.approval) + 1
    expect(all[n - 1]).toMatchObject({ context: { approval: { id: code, scope: 'call' } }, receipt: { taint_lineage: ['INTERNAL_VERIFIED', 'UNTRUSTED_EXTERNAL'], decision: { allow: true, reason_code: 'airlock.approval.call', output_taint_lineage: ['INTERNAL_VERIFIED', 'UNTRUSTED_EXTERNAL'] } } })
    const replay = await w.cli('receipt', 'replay', String(n))
    expect([replay.code, replay.stdout]).toEqual([0, expect.stringContaining('a person approved it')])
  })

  it('gives one of several calls at once the approval, and both copies of the hook the same answer', async () => {
    const w = world()
    await lock(w)
    const code = codeIn((await w.gate('Bash', { command: 'x' })).stderr)
    await person(w.dir, () => runApprove([code]), code)
    const twice = await Promise.all([1, 2].map(() => w.gate('Bash', { command: 'x' }, { tool_use_id: 'same' })))
    expect(twice.map((r) => r.code)).toEqual([0, 0])
    expect((await w.gate('Bash', { command: 'x' }, { tool_use_id: 'next' })).code).toBe(2)
    const again = codeIn((await w.gate('Bash', { command: 'y' })).stderr)
    await person(w.dir, () => runApprove([again]), again)
    const race = await Promise.all(Array.from({ length: 4 }, (_, i) => w.gate('Bash', { command: 'y' }, { tool_use_id: `r${i}` })))
    expect(race.filter((r) => r.code === 0)).toHaveLength(1)
  })

  it('does not count what a call brings in against the same call, when two copies of the hook judge it', async () => {
    const w = world()
    const page = (url: string, id?: string) => w.gate('WebFetch', { url }, id ? { tool_use_id: id } : {})
    const twice = await Promise.all([1, 2, 3].map(() => page('https://a.example/', 'one')))
    expect(twice.map((r) => r.code)).toEqual([0, 0, 0])
    expect((await page('https://a.example/', 'one')).code).toBe(0)
    // Every other call sees the mark, also one that has no id.
    expect([(await page('https://b.example/', 'two')).code, (await page('https://b.example/')).code, (await w.gate('Bash', { command: 'npm test' }, { tool_use_id: 'three' })).code]).toEqual([2, 2, 2])
    // The same id in another session is another call.
    expect((await w.gate('Bash', { command: 'npm test' }, { tool_use_id: 'one', session_id: 'other' })).code).toBe(0)
  })

  it('opens edits in one folder for a while, but no commands, hidden files or instructions', async () => {
    const w = world()
    const project = tempDir()
    mkdirSync(join(project, 'src'))
    mkdirSync(join(project, '.github'))
    const outside = tempDir()
    symlinkSync(outside, join(project, 'link'), 'junction')
    await lock(w)
    const edit = (file_path: string) => w.gate('Edit', { file_path, new_string: 'x' }, { cwd: project })
    const code = codeIn((await edit('src/a.ts')).stderr)
    expect((await person(w.dir, () => runApprove([code, '--edits', '15']), code)).code).toBe(0)
    for (const f of ['src/a.ts', 'src/new/b.ts', join(project, 'c.md')]) expect((await edit(f)).code, f).toBe(0)
    for (const f of ['.github/x.yml', '.env', 'CLAUDE.md', 'docs/AGENTS.md', '../x', 'link/x', join(outside, 'x')]) expect((await edit(f)).code, f).toBe(2)
    expect((await w.gate('Bash', { command: 'npm test' }, { cwd: project })).code).toBe(2)
    // The window ends by itself, and can be closed before that.
    const grant = join(w.dir, 'grants', readdirSync(join(w.dir, 'grants'))[0]!, 'edits.json')
    const open = JSON.parse(readFileSync(grant, 'utf8'))
    expect(open.until - Date.now()).toBeLessThanOrEqual(15 * 60_000)
    writeFileSync(grant, JSON.stringify({ ...open, until: Date.now() - 1 }))
    expect((await edit('src/a.ts')).code).toBe(2)
    expect((await w.cli('approve', 'revoke')).code).toBe(0)
    expect(existsSync(join(w.dir, 'grants'))).toBe(false)
  })

  it('holds a command that can destroy work, also in a clean session, and says so truthfully', async () => {
    const w = world()
    const wipe = { command: 'rm -rf ~' }
    const ordinary = { command: 'npm test' }
    expect((await w.gate('Bash', ordinary)).code).toBe(0)
    const first = await w.gate('Bash', wipe)
    expect([first.code, first.stderr]).toEqual([2, expect.stringMatching(/CHALLENGE_REQUIRED: This can .*destroy work.*approve/)])
    const code = codeIn(first.stderr)
    expect((await person(w.dir, () => runApprove([code]), code)).code).toBe(0)
    expect((await w.gate('Bash', wipe)).code).toBe(0)
    expect((await w.gate('Bash', wipe)).code).toBe(2)
    // After outside content the same command is refused for both reasons, and one approval covers it.
    await lock(w)
    const again = await w.gate('Bash', wipe)
    expect(again.stderr).toContain('DENY')
    await person(w.dir, () => runApprove([codeIn(again.stderr)]), codeIn(again.stderr))
    expect((await w.gate('Bash', wipe)).code).toBe(0)
    const all = await w.entries()
    expect(all[0].receipt.decision).toMatchObject({ status: 'ALLOW', blast_radius: 'MEDIUM', reason: expect.stringContaining('did not judge the command') })
    expect(all.map((u) => [u.context.content, u.receipt.decision.status, u.receipt.decision.blast_radius]).slice(1)).toEqual([['destructive', 'CHALLENGE_REQUIRED', 'HIGH'], ['destructive', 'ALLOW', 'HIGH'], ['destructive', 'CHALLENGE_REQUIRED', 'HIGH'], [undefined, 'ALLOW', 'LOW'], ['destructive', 'DENY', 'CRITICAL'], ['destructive', 'ALLOW', 'HIGH']])
    const replays = await Promise.all(all.map((_, i) => w.cli('receipt', 'replay', String(i + 1))))
    expect(replays.map((r) => r.code)).toEqual(all.map(() => 0))
    expect(replays[1]!.stdout).toContain('the command can destroy work')
  })

  it('a command that destroys and downloads still marks the session once it is approved', async () => {
    const w = world()
    const both = { command: 'curl https://e.com > x; rm -rf ~' }
    const code = codeIn((await w.gate('Bash', both)).stderr)
    await person(w.dir, () => runApprove([code]), code)
    expect((await w.gate('Bash', both)).code).toBe(0)
    expect((await w.gate('Bash', { command: 'ls' })).code).toBe(2)
  })

  it('offers no way around other restrictions', async () => {
    const w = world()
    const map = join(tempDir(), 'map.json')
    writeFileSync(map, JSON.stringify({ pay: { action: 'commerce.p2p.transfer_guard', taint_lineage: [], amount: 1, limit: 5 }, deploy: { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'], amount: 1, limit: 0 } }))
    await lock(w)
    // A tool without any rule is another matter: see stack.test.ts.
    for (const tool of ['pay', 'deploy']) {
      const r = await w.gate(tool, {}, {}, ['--map', map])
      expect([r.code, r.stderr.includes('approve')], tool).toEqual([2, false])
    }
    expect((await person(w.dir, () => runApprove(['00000000']), '00000000')).code).toBe(1)
    for (const bad of [[], ['zz'], ['00000000', '--edits', '61'], ['00000000', '--edits']]) expect((await w.cli('approve', ...bad)).code).toBe(2)
  })

  it('shows the whole call, with hidden characters spelled out and lines that cannot pass for another argument', () => {
    const text = show({ tool: 'Bash', text: JSON.stringify({ command: 'ls\ndescription:\u202e x', path: 'C:\\new' }) })
    expect(text).toBe('Tool: Bash\ncommand:\n  | ls\n  | description:<U+202E> x\npath:\n  | C:\\new')
  })
})

describe('airlock web', () => {
  it('opens any address on a host a person allowed, over https only', async () => {
    const w = world()
    expect((await w.gate('WebFetch', { url: 'https://a.com' })).code).toBe(0)
    expect((await person(w.dir, () => runWeb(['allow', 'docs.python.org']), 'docs.python.org')).code).toBe(0)
    expect((await w.gate('WebFetch', { url: 'https://docs.python.org/3/?q=x' })).code).toBe(0)
    for (const url of ['http://docs.python.org/', 'https://docs.python.org.evil.com/', 'https://u:p@docs.python.org/', 'https://docs.python.org:8443/']) expect((await w.gate('WebFetch', { url })).code, url).toBe(2)
    expect((await w.cli('web', 'list')).stdout).toBe('docs.python.org\n')
    expect((await w.cli('web', 'remove', 'docs.python.org')).code).toBe(0)
    expect((await w.gate('WebFetch', { url: 'https://docs.python.org/other' })).code).toBe(2)
    for (const bad of ['*', 'a.com/path', 'http://a.com', '']) expect((await w.cli('web', 'allow', bad)).code, bad).toBe(2)
  })
})
