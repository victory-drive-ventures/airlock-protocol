// SPDX-License-Identifier: Apache-2.0
// Approvals with a passkey, against a stand-in for the browser and its passkeys: it reads AirLock's page and signs as WebAuthn does.
import { chmodSync, copyFileSync, existsSync, readdirSync, readFileSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import http from 'node:http'
import { join } from 'node:path'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { runApprove, runWeb } from '../src/approve'
import { dispatch } from '../src/main'
import { browser, runPasskey } from '../src/passkey'
import { account, lockPlace } from '../src/passkeylock'
import { runSites } from '../src/sites'
import { noteStop } from '../src/stops'
import { runTrustSetup } from '../src/trustsetup'
import { buildPackage, run, tempDir } from './helpers'

// The commands write straight to the file descriptor.
const said = vi.hoisted(() => ({ text: '' }))
vi.mock('../src/io', async (real) => ({ ...(await real<typeof import('../src/io')>()), out: (t: string) => void (said.text += t), err: (t: string) => void (said.text += t) }))
vi.setConfig({ testTimeout: 60_000 })
let entry = ''
beforeAll(() => {
  entry = buildPackage('cli')
}, 60_000)

const sha = (b: string | Buffer): Buffer => createHash('sha256').update(b).digest()
const GOOGLE = 'ea9b8d664d011d213ce4b6b48cb575d4'
interface Key {
  id: Buffer
  key: KeyObject
  pub: KeyObject
  flags: number
  count: number
}
const newKey = (flags = 0x0d, count = 0): Key => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { id: randomBytes(16), key: privateKey, pub: publicKey, flags, count }
}

let port = 0
let dir = ''
const origin = (): string => `http://localhost:${port}`
const request = (url: string, method: string, headers: Record<string, string>, body = ''): Promise<{ status: number; text: string; headers: http.IncomingHttpHeaders }> =>
  new Promise((done, fail) => {
    const q = http.request({ agent: false, host: '127.0.0.1', port, path: url, method, headers: { host: `localhost:${port}`, ...headers } }, (r) => {
      let text = ''
      r.on('data', (d) => (text += d)).on('end', () => done({ status: r.statusCode!, text, headers: r.headers }))
    })
    q.on('error', fail)
    q.end(body)
  })

interface Data {
  text: string
  sign?: { challenge: string; ids: string[] }
  make?: { challenge: string; ids: string[] }
}
/** What a person does on the page. */
type Act = (data: Data, post: (body: object) => Promise<{ say: string; next?: Data['make'] }>, path: string) => Promise<void>
const signed = (k: Key, challenge: string, more: { origin?: string; flags?: number; type?: string } = {}): object => {
  const client = Buffer.from(JSON.stringify({ type: more.type ?? 'webauthn.get', challenge, origin: more.origin ?? origin() }))
  const auth = Buffer.concat([sha('localhost'), Buffer.from([more.flags ?? k.flags]), Buffer.alloc(4)])
  auth.writeUInt32BE(k.count, 33)
  return { signed: { credentialId: k.id.toString('base64url'), clientDataJSON: client.toString('base64url'), authenticatorData: auth.toString('base64url'), signature: sign('sha256', Buffer.concat([auth, sha(client)]), k.key).toString('base64url') } }
}
const made = (k: Key, challenge: string, more: { flags?: number; alg?: number } = {}): object => {
  const count = Buffer.alloc(4)
  count.writeUInt32BE(k.count)
  const auth = Buffer.concat([sha('localhost'), Buffer.from([(more.flags ?? k.flags) | 0x40]), count, Buffer.from(GOOGLE, 'hex'), Buffer.from([0, k.id.length]), k.id, Buffer.alloc(8)])
  return { made: { id: k.id.toString('base64url'), client: Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin: origin() })).toString('base64url'), auth: auth.toString('base64url'), key: k.pub.export({ type: 'spki', format: 'der' }).toString('base64url'), alg: more.alg ?? -7 } }
}
const approveWith = (k: Key): Act => async (d, post) => void (await post(signed(k, d.sign!.challenge)))

/** Runs a command as a person at a terminal would, and lets `act` use the page it opens. */
async function person(command: () => Promise<number | null>, act?: Act): Promise<{ code: number | null; text: string; pages: number }> {
  let pages = 0
  said.text = ''
  const before = [process.stdin.isTTY, process.stdout.isTTY]
  process.stdin.isTTY = process.stdout.isTTY = true
  let acting: Promise<void> | undefined
  vi.spyOn(browser, 'open').mockImplementation((url) => {
    pages++
    acting = (async () => {
      const path = new URL(url).pathname
      const page = await request(path, 'GET', {})
      const data = JSON.parse(/<script type="application\/json" id="data">(.*?)<\/script>/s.exec(page.text)![1]!) as Data
      await act?.(data, async (body) => JSON.parse((await request(path, 'POST', { origin: origin() }, JSON.stringify(body))).text) as { say: string }, path)
    })()
  })
  try {
    const code = await command()
    await acting
    return { code, text: said.text, pages }
  } finally {
    ;[process.stdin.isTTY, process.stdout.isTTY] = before as [boolean, boolean]
  }
}

const saved = { ...process.env }
beforeEach(() => {
  dir = tempDir()
  port = 20_000 + Math.floor(Math.random() * 20_000)
  Object.assign(process.env, { AIRLOCK_STATE_DIR: dir, AIRLOCK_PASSKEY_PORT: String(port), AIRLOCK_FAIL_CLOSED: 'true', AIRLOCK_TOOL_MAP: '', AIRLOCK_POLICY_WASM: '', AIRLOCK_GATE_TIMEOUT_MS: '30000' })
})
afterEach(() => {
  vi.restoreAllMocks()
  for (const k of ['AIRLOCK_STATE_DIR', 'AIRLOCK_PASSKEY_PORT', 'AIRLOCK_FAIL_CLOSED', 'AIRLOCK_TOOL_MAP', 'AIRLOCK_POLICY_WASM', 'AIRLOCK_GATE_TIMEOUT_MS']) if (saved[k] === undefined) delete process.env[k]
  else process.env[k] = saved[k]
})

const RISKY = 'git reset --hard HEAD~1'
let calls = 0
const work = tempDir()
const gate = (command: string, id = `t${++calls}`) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name: 'Bash', tool_input: { command }, tool_use_id: id, cwd: work }), {})
const ask = async (command = RISKY): Promise<string> => /airlock-mcp approve ([0-9a-f]{8})/.exec((await gate(command)).stderr)![1]!
const enroll = async (k: Key, name = 'laptop') => person(() => runPasskey(['add', name]), async (d, post) => void (await post(made(k, d.make!.challenge))))
const grants = (): string => join(dir, 'grants', readdirSync(join(dir, 'grants'))[0]!)

describe('approvals with a passkey', () => {
  it('allows one exact call, once, and the receipt names the passkey', async () => {
    const k = newKey()
    const added = await enroll(k)
    expect([added.code, added.text]).toEqual([0, expect.stringMatching(/kept by Google Password Manager[^]*can be copied[^]*spare/)])
    const id = await ask()
    let shown = ''
    const r = await person(() => runApprove([id]), async (d, post) => {
      shown = d.text
      await post(signed(k, d.sign!.challenge))
    })
    expect([r.code, r.pages, shown]).toEqual([0, 1, expect.stringContaining(RISKY)])
    expect((await gate(`${RISKY} `)).code).toBe(2)
    const file = readdirSync(grants()).find((f) => f.endsWith('.once'))!
    copyFileSync(join(grants(), file), join(dir, 'copy'))
    // Two installed hooks judge one call twice and get the same answer. Another call does not, even when the approval is put back.
    expect([(await gate(RISKY, 'same')).code, (await gate(RISKY, 'same')).code, (await gate(RISKY)).code]).toEqual([0, 0, 2])
    copyFileSync(join(dir, 'copy'), join(grants(), file))
    expect((await gate(RISKY)).code).toBe(2)
    writeFileSync(join(grants(), file), ` ${readFileSync(join(dir, 'copy'), 'utf8')}`)
    expect((await gate(RISKY)).code).toBe(2)
    expect((await run(entry, ['receipt', 'seal', '--ledger', 'opfs'], '', {})).code).toBe(0)
    const approvals = readFileSync(join(dir, 'ledger/airlock-ledger.ndjson'), 'utf8').trim().split('\n').map((l) => JSON.parse(l).unmapped.context.approval)
    expect(approvals.filter(Boolean)).toEqual(Array(2).fill({ id, scope: 'call', passkey: expect.stringMatching(/^[\w-]{43}$/) }))
    const n = approvals.findIndex(Boolean) + 1
    expect((await run(entry, ['receipt', 'replay', String(n)], '', {})).stdout).toContain('with the passkey')
  })

  it('trusts a site in one project, only with a passkey, and never one where anyone can post', async () => {
    const project = join(tempDir(), 'app')
    const other = join(tempDir(), 'other')
    for (const d of [project, other]) execFileSync('git', ['init', '-q', d])
    const trust = (...args: string[]) => runSites(args, project)
    let n = 0
    /** A new session reads the site and then runs a command. */
    const after = async (cwd: string, url = 'https://docs.example.com/a') => {
      const session_id = `site${n++}`
      const hook = (tool_name: string, tool_input: object) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ hook_event_name: 'PreToolUse', session_id, tool_use_id: `${session_id}${tool_name}`, cwd, tool_name, tool_input }), {})
      expect((await hook('WebFetch', { url, prompt: 'p' })).code).toBe(0)
      return (await hook('Bash', { command: 'echo x > y' })).code
    }
    const none = await person(() => trust('site', 'docs.example.com'), async (d, post) => { expect(d.make).toBeDefined(); await post({ cancel: true }) })
    // Someone without a passkey is asked to make one first.
    expect([none.code, none.pages, none.text]).toEqual([1, 1, expect.stringMatching(/you have none on this computer yet.*Nothing was saved/s)])
    const k = newKey()
    await enroll(k)
    for (const h of ['github.com', 'gist.github.com', 'context7.com', 'netlify.app', 'xn--pple-43d.com']) expect((await person(() => trust('site', h), async () => undefined)).code, h).toBe(1)
    for (const a of [['http://docs.example.com'], ['docs.example.com/a'], ['10.0.0.1'], ['docs.example.com', '--days', '91'], []]) expect((await person(() => trust('site', ...a), async () => undefined)).code, a.join(' ')).toBe(2)
    mkdirSync(join(project, 'docs/deep'), { recursive: true })
    expect(await after(project)).toBe(2)
    let shown = ''
    const yes = await person(() => trust('site', 'docs.example.com'), async (d, post) => { shown = d.text; await post(signed(k, d.sign!.challenge)) })
    expect([yes.code, shown]).toEqual([0, expect.stringMatching(/https:\/\/docs\.example\.com[^]*30 days/)])
    expect([await after(project), await after(other), await after(project, 'https://evil.example/a'), await after(project, 'http://docs.example.com/a')]).toEqual([0, 2, 2, 2])
    // Any change breaks the signature.
    const file = join(dir, 'trusted-sites.json')
    const text = readFileSync(file, 'utf8')
    for (const [a, b] of [['docs.example.com', 'evil.example'], ['"until": 1', '"until": 1.0e0'], [/"proof": \{[^]*\}/, '"x": 1']] as const) {
      writeFileSync(file, text.replace(a, b))
      expect(await after(project, b === 'evil.example' ? 'https://evil.example/a' : undefined), String(a)).toBe(2)
    }
    writeFileSync(file, text)
    expect(await after(project)).toBe(0)
    // The agent often works in a folder further down.
    expect(await after(join(project, 'docs/deep'))).toBe(0)
    expect(await trust('remove', 'docs.example.com')).toBe(0)
    mkdirSync(join(project, 'docs/deep'), { recursive: true })
    expect(await after(project)).toBe(2)
  })

  it('trusts official documentation or Context7 in one project, and nothing beyond what was signed', async () => {
    const project = join(tempDir(), 'app')
    execFileSync('git', ['init', '-q', project])
    const trust = (...args: string[]) => runSites(args, project)
    let n = 0
    const after = async (tool: string, input: object) => {
      const session_id = `docs${n++}`
      const hook = (tool_name: string, tool_input: object) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ hook_event_name: 'PreToolUse', session_id, tool_use_id: `${session_id}-${n++}`, cwd: project, tool_name, tool_input }), {})
      expect((await hook(tool, input)).code).toBe(0)
      return (await hook('Bash', { command: 'echo x > y' })).code
    }
    const page = (url: string) => after('WebFetch', { url, prompt: 'p' })
    const lookup = () => after('mcp__context7__query-docs', { libraryId: '/a/b', query: 'q' })
    expect((await run(entry, ['service', 'add', 'context7'], '', {})).code).toBe(0)
    const k = newKey()
    await enroll(k)
    // Read without a lock from the start, until the person switches it off. The part where visitors share code is not covered.
    const node = 'https://nodejs.org/api/fs.html'
    expect([await page(node), await page('https://go.dev/play/p/x'), await page('https://evil.example/')]).toEqual([0, 2, 2])
    said.text = ''
    expect([await trust('docs'), said.text]).toEqual([0, expect.stringContaining('Nothing to do')])
    expect(await trust('docs', 'off')).toBe(0)
    expect(await page(node)).toBe(2)
    // Switching it on again takes a person at a terminal, and the passkey.
    expect([await trust('docs', 'on'), await page(node)]).toEqual([1, 2])
    expect((await person(() => trust('docs', 'on'), async (d, post) => { expect(d.text).toContain('nodejs.org'); await post(signed(k, d.sign!.challenge)) })).code).toBe(0)
    expect(await page(node)).toBe(0)
    writeFileSync(join(dir, 'official-docs.json'), '{')
    expect(await page(node)).toBe(2)
    for (const a of [['service', 'github'], ['service'], ['docs', '--days', '91'], ['docs', 'x']]) expect((await person(() => trust(...a), async () => undefined)).code, a.join(' ')).toBe(2)
    expect([await page('https://nodejs.org/api/fs.html'), await lookup()]).toEqual([2, 2])
    let shown = ''
    const agree = (...a: string[]) => person(() => trust(...a), async (d, post) => { shown = d.text; await post(signed(k, d.sign!.challenge)) })
    expect((await agree('docs')).code).toBe(0)
    expect(shown).toMatch(/nodejs\.org[^]*docs\.github\.com|docs\.github\.com[^]*nodejs\.org/)
    expect([await page('https://nodejs.org/api/fs.html'), await page('https://github.com/a'), await page('https://nodejs.org.evil.example/'), await lookup()]).toEqual([0, 2, 2, 2])
    // A site added to the list afterwards was never signed.
    const file = join(dir, 'trusted-sites.json')
    const text = readFileSync(file, 'utf8')
    writeFileSync(file, text.replace('"https://nodejs.org",', '"https://nodejs.org", "https://evil.example",'))
    expect(await page('https://nodejs.org/api/fs.html')).toBe(2)
    writeFileSync(file, text)
    expect((await agree('service', 'context7')).code).toBe(0)
    expect(shown).toMatch(/Anyone can add a library to Context7/)
    expect(await lookup()).toBe(0)
    const gh = (path: string) => after('Bash', { command: `curl -s https://api.github.com/repos/${path}` })
    expect(await gh('Me/app/commits')).toBe(2)
    expect((await agree('github', 'Me')).code).toBe(0)
    expect(shown).toMatch(/Owner on GitHub: me\n[^]*Not covered: issues/)
    expect([await gh('Me/app/commits'), await gh('me/app/issues'), await gh('you/app/commits')]).toEqual([0, 2, 2])
    expect((await person(() => trust('github', 'a/b'), async () => undefined)).code).toBe(2)
    said.text = ''
    await trust('list')
    expect(said.text).toMatch(/^docs  until .*\ncontext7  until .*\ngithub:me  until /)
    expect(said.text).toContain('trust docs on')
    expect(await trust('remove', 'github:me')).toBe(0)
    expect(await gh('me/app/commits')).toBe(2)
    expect([await trust('remove', 'docs'), await trust('remove', 'context7')]).toEqual([0, 0])
    expect([await page('https://nodejs.org/api/fs.html'), await lookup()]).toEqual([2, 2])
  })

  describe('one page for everything a person trusts', () => {
    const [had, HOME] = [{ ...process.env }, ['CLAUDE_CONFIG_DIR', 'CODEX_HOME', 'GIT_CONFIG_GLOBAL']]
    let [settings, app, api, stranger] = ['', '', '', '']
    let n = 0
    const after = async (cwd: string, url: string) => {
      const session_id = `all${n++}`
      const hook = (tool_name: string, tool_input: object) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ hook_event_name: 'PreToolUse', session_id, tool_use_id: `${session_id}${tool_name}`, cwd, tool_name, tool_input }), {})
      expect((await hook('WebFetch', { url, prompt: 'p' })).code).toBe(0)
      return (await hook('Bash', { command: 'echo x > y' })).code
    }
    interface Page { pick: { groups: { title: string; items: { name: string; note: string; on: boolean; list?: string[] }[] }[] } }
    type Send = (body: object) => Promise<{ say: string; sign?: { challenge: string }; done?: boolean }>
    const names = (d: Page, g: number, on?: boolean) => d.pick.groups[g]!.items.filter((i) => on === undefined || i.on === on).map((i) => i.name)
    const start = (act: (d: Page, post: Send) => Promise<unknown>, ...args: string[]) => person(() => runTrustSetup(args, app), async (d, post) => void (await act(d as unknown as Page, post as Send)))
    const ticked = (d: Page) => d.pick.groups.map((g) => g.items.flatMap((i, at) => (i.on ? [at] : [])))
    const k = newKey()
    beforeEach(async () => {
      settings = tempDir()
      ;[app, api, stranger] = ['app', 'api', 'stranger'].map((d) => join(tempDir(), d)) as [string, string, string]
      Object.assign(process.env, { CLAUDE_CONFIG_DIR: settings, CODEX_HOME: settings, GIT_CONFIG_GLOBAL: join(settings, 'gitconfig') })
      writeFileSync(join(settings, 'gitconfig'), '[user]\n\temail = ann@shop.example\n')
      for (const [d, owner] of [[app, 'ann'], [api, 'ann'], [stranger, 'mallory']] as const) {
        execFileSync('git', ['init', '-q', d])
        execFileSync('git', ['-C', d, 'remote', 'add', 'origin', `https://github.com/${owner}/x.git`])
      }
      writeFileSync(join(settings, '.claude.json'), JSON.stringify({ projects: { [api]: {}, [join(settings, 'gone')]: {} } }))
      // The list is offered here only while the person has switched off reading it everywhere.
      writeFileSync(join(dir, 'official-docs.json'), '{"on":false}')
      writeFileSync(join(settings, 'config.toml'), `[projects.'${stranger}']\ntrust_level = "trusted"\n[other]\n`)
      await enroll(k)
    })
    afterEach(() => {
      for (const v of HOME) if (had[v] === undefined) delete process.env[v]
      else process.env[v] = had[v]
    })

    it('suggests what is on this computer, and one signature covers exactly what was ticked', async () => {
      const r = await start(async (d, post) => {
        expect(names(d, 0, true)).toEqual(['shop.example', expect.stringContaining('Official documentation')])
        expect(names(d, 0, false)).toEqual(['Context7', 'What ann publishes on GitHub', 'What mallory publishes on GitHub'])
        expect(names(d, 1, true)).toEqual(['app', 'api', 'stranger'])
        expect(d.pick.groups[0]!.items[1]!.list).toContain('nodejs.org')
        // Without the third project, and with a site that the person types.
        const { sign } = await post({ picked: { ticked: [ticked(d)[0], [0, 1]], typed: 'Status.shop.example, https://blog.shop.example' } })
        expect((await post(signed(k, sign!.challenge))).done).toBe(true)
      })
      expect([r.code, r.pages, r.text]).toEqual([0, 1, expect.stringMatching(/Trusted for 30 days: shop\.example, www\.shop\.example, docs, status\.shop\.example, blog\.shop\.example\nIn:/)])
      expect([await after(app, 'https://shop.example/a'), await after(api, 'https://status.shop.example/a'), await after(api, 'https://nodejs.org/api')]).toEqual([0, 0, 0])
      expect([await after(stranger, 'https://shop.example/a'), await after(app, 'https://evil.example/a')]).toEqual([2, 2])
      // The next time, the page shows what was chosen, and the new choice takes its place.
      await start(async (d, post) => {
        expect(names(d, 0, true)).toEqual(['shop.example', expect.stringContaining('Official'), 'status.shop.example', 'blog.shop.example'])
        expect(names(d, 1, true)).toEqual(['app', 'api'])
        const { sign } = await post({ picked: { ticked: [[1], [0]], typed: '' } })
        await post(signed(k, sign!.challenge))
      })
      expect([await after(app, 'https://nodejs.org/api'), await after(app, 'https://shop.example/a'), await after(api, 'https://nodejs.org/api')]).toEqual([0, 2, 2])
    })

    it('ticks a GitHub owner beforehand only after a push from this computer', async () => {
      const inner = join(app, 'tools', 'x')
      const log = (repo: string, name: string, line: string) => {
        const at = join(repo, '.git', 'logs', ...name.split('/').slice(0, -1))
        mkdirSync(at, { recursive: true })
        writeFileSync(join(at, name.split('/').at(-1)!), `0 1 A <a@b> 1 +0000\t${line}\n`)
      }
      execFileSync('git', ['init', '-q', inner])
      execFileSync('git', ['-C', inner, 'remote', 'add', 'origin', 'https://github.com/tools/x.git'])
      log(inner, 'refs/remotes/origin/main', 'update by push')
      log(app, 'refs/remotes/origin/main', 'fetch: fast-forward')
      // A clone in which nobody has committed is someone else's, whatever its files say.
      log(stranger, 'refs/remotes/origin/main', 'update by push')
      log(stranger, 'HEAD', 'clone: from https://github.com/mallory/x.git')
      await start(async (d, post) => {
        expect(names(d, 0, true).slice(2)).toEqual(['What tools publishes on GitHub'])
        expect(names(d, 0, false).sort()).toEqual(['Context7', 'What ann publishes on GitHub', 'What mallory publishes on GitHub'])
        await post({ cancel: true })
      })
    })

    it('says what each choice would have prevented, and lists the sites that stopped the projects most, unticked', async () => {
      const stop = (folder: string, times: number, ...sources: string[]) => { for (let i = 0; i < times; i++) noteStop(folder, sources) }
      stop(app, 2, 'https://shop.example')
      stop(api, 4, 'https://wiki2.partner.example')
      stop(app, 3, 'github partner')
      stop(app, 2, 'https://seldom.example')
      stop(app, 9, 'https://gitlab.com')
      stop(app, 9, 'https://mixed.example', '?')
      stop(tempDir(), 9, 'https://elsewhere.example')
      const r = await start(async (d, post) => {
        const items = d.pick.groups[0]!.items
        expect(items[0]!.note).toContain('It would have prevented 2 stops in the last 30 days.')
        expect(items.slice(-2).map((i) => [i.name, i.on, /prevented (\d+) stops/.exec(i.note)?.[1]])).toEqual([['wiki2.partner.example', false, '4'], ['What partner publishes on GitHub', false, '3']])
        expect(JSON.stringify(items)).not.toMatch(/seldom|gitlab|mixed|elsewhere/)
        const { sign } = await post({ picked: { ticked: [[items.length - 2], [1]], typed: '' } })
        await post(signed(k, sign!.challenge))
      })
      expect([r.code, await after(api, 'https://wiki2.partner.example/a'), await after(app, 'https://wiki2.partner.example/a')]).toEqual([0, 0, 2])
    })

    it('counts nothing that was changed afterwards, or is over, and can take single sites out', async () => {
      await start(async (_, post) => post(signed(k, (await post({ picked: { ticked: [[0, 1], [0]], typed: '' } })).sign!.challenge)))
      const file = join(dir, 'trusted-setup.json'), text = readFileSync(file, 'utf8'), s = JSON.parse(text)[0]
      expect(await after(app, 'https://shop.example/a')).toBe(0)
      for (const [more, cwd, url] of [[{ origins: [...s.origins, 'https://evil.example'] }, app, 'https://evil.example/a'], [{ projects: [...s.projects, join(api, '.git')] }, api, 'https://shop.example/a'], [{ until: s.until + 1 }, app, 'https://shop.example/a'], [{ until: Date.now() - 1 }, app, 'https://shop.example/a'], [{ sites: [...s.sites, 'https://evil.example'] }, app, 'https://nodejs.org/a'], [{ proof: undefined }, app, 'https://shop.example/a']] as const) {
        writeFileSync(file, JSON.stringify([{ ...s, ...more }]))
        expect(await after(cwd, url), Object.keys(more)[0]).toBe(2)
      }
      writeFileSync(file, text)
      said.text = ''
      await runSites(['list'], app)
      expect(said.text).toMatch(/^shop\.example, www\.shop\.example, docs {2}until .* in these projects/)
      expect(await runSites(['remove', 'shop.example'], app)).toBe(0)
      expect([await after(app, 'https://shop.example/a'), await after(app, 'https://nodejs.org/api')]).toEqual([2, 0])
      expect([await runSites(['remove', 'shop.example'], app), await runSites(['remove', 'docs'], app), await runSites(['remove', 'www.shop.example'], app)]).toEqual([1, 0, 0])
      expect(JSON.parse(readFileSync(file, 'utf8'))).toEqual([])
    })

    it('takes only its own boxes and sites that can be trusted, and saves nothing without the signature', async () => {
      for (const picked of [{ ticked: [[], [0]], typed: '' }, { ticked: [[0], []], typed: '' }, { ticked: [[99], [0]] }, { ticked: [[0], [-1]] }, { ticked: 'x' }, {}, ...['github.com', 'mail.google.com', 'http://shop.example', '10.0.0.1', 'xn--pple-43d.com'].map((typed) => ({ ticked: [[0], [0]], typed }))]) {
        const r = await start(async (_, post) => {
          const a = await post({ picked })
          expect([a.sign, a.say], JSON.stringify(picked)).toEqual([undefined, expect.stringMatching(/^Not yet: /)])
          await post({ cancel: true })
        })
        expect(r.code, JSON.stringify(picked)).toBe(1)
      }
      // A signature for one choice is worth nothing for the next one, and neither is somebody else's.
      const other = await start(async (_, post) => {
        const first = (await post({ picked: { ticked: [[1], [0]], typed: '' } })).sign!.challenge
        await post({ picked: { ticked: [[0, 1], [0]], typed: '' } })
        await post(signed(k, first))
      })
      const wrong = await start(async (_, post) => post(signed(newKey(), (await post({ picked: { ticked: [[1], [0]], typed: '' } })).sign!.challenge)))
      const none = await start(async (_, post) => post(signed(k, 'AAAA')))
      expect([other.code, wrong.code, none.code, existsSync(join(dir, 'trusted-setup.json'))]).toEqual([1, 1, 1, false])
      expect((await start(async () => undefined, '--days', '91')).code).toBe(2)
    })

    it('does not take a mail provider for the person’s own site', async () => {
      for (const at of ['gmail.com', 'outlook.com', 'yahoo.co.uk', 'users.noreply.github.com', 'github.com']) {
        writeFileSync(join(settings, 'gitconfig'), `[user]\n\temail = ann@${at}\n`)
        await start(async (d, post) => {
          expect(names(d, 0)[0], at).toContain('Official documentation')
          await post({ cancel: true })
        })
      }
    })
  })

  it('trusts a site in the person\'s own repositories inside a project too, and in no others', async () => {
    const top = join(tempDir(), 'work')
    const git = (cwd: string, ...a: string[]) => execFileSync('git', ['-c', 'user.name=a', '-c', 'user.email=a@b.c', ...a], { cwd, stdio: 'pipe' })
    const repo = (name: string, remote?: string) => {
      const at = join(top, name)
      execFileSync('git', ['init', '-q', at])
      if (remote) git(at, 'remote', 'add', 'origin', remote)
      return at
    }
    const outer = repo('.', 'git@github.com:me/work.git')
    const [mine, deep, same] = [repo('mine'), repo('mine/deep'), repo('same', 'https://github.com/Me/other')]
    const not = { theirs: repo('theirs', 'https://github.com/them/x'), local: repo('local', join(top, 'theirs')), hidden: repo('hidden'), theirsToo: repo('theirs/inner'), dep: repo('node_modules/dep'), beside: join(tempDir(), 'beside') }
    execFileSync('git', ['init', '-q', not.beside])
    writeFileSync(join(not.hidden, '.git/config'), '[include]\n path = more\n')
    // A worktree of an inner repository lives elsewhere. A file that only says so does not make a folder one.
    git(mine, 'commit', '-q', '--allow-empty', '-m', 'x')
    const tree = join(tempDir(), 'tree')
    git(mine, 'worktree', 'add', '-q', tree)
    const fake = tempDir()
    copyFileSync(join(tree, '.git'), join(fake, '.git'))
    const k = newKey()
    await enroll(k)
    let n = 0
    const after = async (cwd: string, url = 'https://docs.example.com/a') => {
      const session_id = `i${n++}`
      const call = (kind: string, event: string, v: object) => run(entry, [kind, '--hook', event, ...(kind === 'gate' ? ['--fail-closed'] : []), '--agent', 'claude-code'], JSON.stringify({ session_id, cwd, tool_use_id: `${session_id}-${n++}`, ...v }), { AIRLOCK_STATE_DIR: dir, AIRLOCK_PASSKEY_PORT: String(port) })
      const page = { tool_name: 'WebFetch', tool_input: { url, prompt: 'p' } }
      await call('gate', 'pre-tool-use', page)
      await call('observe', 'post-tool-use', { ...page, tool_response: 'x' })
      return (await call('gate', 'pre-tool-use', { tool_name: 'Bash', tool_input: { command: 'echo x > y' } })).code
    }
    let shown = ''
    expect((await person(() => runSites(['site', 'docs.example.com'], outer), async (d, post) => { shown = d.text; await post(signed(k, d.sign!.challenge)) })).code).toBe(0)
    const [covered, others] = shown.split('Not covered')
    for (const r of ['mine', 'mine/deep', 'same']) expect(covered!.split(/\n|: /), r).toContain(r)
    for (const r of ['theirs', 'local', 'hidden', 'theirs/inner']) expect(others!.split(/\n|: /), r).toContain(r)
    const all = async (folders: object) => Object.fromEntries(await Promise.all(Object.entries(folders).map(async ([name, at]) => [name, await after(at as string)])))
    expect(await all({ outer, mine, deep, same, tree })).toEqual({ outer: 0, mine: 0, deep: 0, same: 0, tree: 0 })
    expect(await all({ ...not, fake })).toEqual({ theirs: 2, local: 2, hidden: 2, theirsToo: 2, dep: 2, beside: 2, fake: 2 })
    // The signature covers it, so an older trust stays with its own project, and nobody can widen one.
    const file = join(dir, 'trusted-sites.json')
    const [site] = JSON.parse(readFileSync(file, 'utf8')) as [Record<string, unknown>]
    writeFileSync(file, JSON.stringify([{ ...site, inside: undefined }]))
    expect(await all({ outer, mine })).toEqual({ outer: 2, mine: 2 })
    // Trust in an inner one never reaches outwards.
    writeFileSync(file, '[]')
    expect((await person(() => runSites(['site', 'docs.example.com'], mine), approveWith(k))).code).toBe(0)
    expect(await all({ outer, mine, deep, same })).toEqual({ outer: 2, mine: 0, deep: 0, same: 2 })
    // The list of official documentation reaches as far as a site does.
    writeFileSync(join(dir, 'official-docs.json'), '{"on":false}')
    const node = 'https://nodejs.org/api/fs.html'
    expect((await person(() => runSites(['docs'], outer), approveWith(k))).code).toBe(0)
    expect(await Promise.all([outer, mine, not.theirs, not.beside].map((at) => after(at, node)))).toEqual([0, 0, 2, 2])
  })

  it('refuses an approval that no passkey signed, or that was changed afterwards', async () => {
    const k = newKey()
    await enroll(k)
    const id = await ask()
    expect((await person(() => runApprove([id]), approveWith(k))).code).toBe(0)
    const file = join(grants(), readdirSync(grants()).find((f) => f.endsWith('.once'))!)
    const good = JSON.parse(readFileSync(file, 'utf8'))
    for (const bad of [{ id, until: good.until }, { ...good, until: good.until + 60_000 }, { ...good, id: '00000000' }, { ...good, proof: { ...good.proof, origin: 'http://localhost:1' } }, { ...good, proof: { ...good.proof, userVerified: false } }]) {
      writeFileSync(file, JSON.stringify(bad))
      expect((await gate(RISKY)).code, JSON.stringify(bad).slice(0, 80)).toBe(2)
    }
    // A signature for one call does not fit another.
    const other = 'git push --force origin main'
    const second = await ask(other)
    expect((await person(() => runApprove([second]), approveWith(k))).code).toBe(0)
    for (const f of readdirSync(grants()).filter((x) => x.endsWith('.once'))) writeFileSync(join(grants(), f), JSON.stringify(good))
    expect((await gate(other)).code).toBe(2)
  })

  it('refuses a wrong PIN, a cancelled prompt and every signature that does not fit', async () => {
    const k = newKey(0x0d, 5)
    await enroll(k)
    k.count = 6
    const id = await ask()
    const wrong: [string, Act, RegExp][] = [
      ['cancelled', async (_d, post) => void (await post({ cancel: true })), /cancelled/],
      ['no PIN', async (d, post) => void (await post(signed(k, d.sign!.challenge, { flags: 0x01 }))), /no PIN, face or finger/],
      ['another passkey', async (d, post) => void (await post(signed(newKey(), d.sign!.challenge))), /not one of yours/],
      ['the right id, another key', async (d, post) => void (await post(signed({ ...newKey(), id: k.id, count: 6 }, d.sign!.challenge))), /signature is not valid/],
      ['another request', async (_d, post) => void (await post(signed(k, randomBytes(32).toString('base64url')))), /challenge_mismatch/],
      ['another address', async (d, post) => void (await post(signed(k, d.sign!.challenge, { origin: 'http://localhost:3000' }))), /origin_mismatch/],
      ['a counter that went back', async (d, post) => void (await post(signed({ ...k, count: 2 }, d.sign!.challenge))), /may have been copied/],
      ['nonsense', async (_d, post) => void (await post({ signed: 7 })), /not one of yours/],
    ]
    for (const [what, act, why] of wrong) {
      const r = await person(() => runApprove([id]), act)
      expect([what, r.code, r.text]).toEqual([what, 1, expect.stringMatching(why)])
    }
    // A wrong PIN ends in the browser, which lets the person try again on the same page.
    const again = await person(() => runApprove([id]), async (d, post) => {
      expect((await post({ failed: 'NotAllowedError' })).say).toContain('try again')
      await post(signed(k, d.sign!.challenge))
    })
    expect(again.code).toBe(0)
  })

  it('needs a passkey that is already there to add or remove one', async () => {
    const [first, second, thief] = [newKey(), newKey(0x05), newKey()]
    await enroll(first)
    const list = () => JSON.parse(readFileSync(join(dir, 'passkeys.json'), 'utf8')).map((k: { name: string }) => k.name)
    // Straight to the new passkey, or confirmed with the wrong one.
    expect((await person(() => runPasskey(['add', 'thief']), async (_d, post) => void (await post(made(thief, 'x'))))).code).toBe(1)
    expect((await person(() => runPasskey(['add', 'thief']), async (d, post) => void (await post(signed(thief, d.sign!.challenge))))).code).toBe(1)
    expect(list()).toEqual(['laptop'])
    const r = await person(() => runPasskey(['add', 'spare']), async (d, post) => {
      const a = await post(signed(first, d.sign!.challenge))
      await post(made(second, a.next!.challenge))
    })
    expect([r.code, r.text, list()]).toEqual([0, expect.stringContaining('stays on the device'), ['laptop', 'spare']])
    expect((await person(() => runPasskey(['remove', 'laptop']), approveWith(thief))).code).toBe(1)
    expect((await person(() => runPasskey(['remove', 'laptop']), approveWith(second))).code).toBe(0)
    expect(list()).toEqual(['spare'])
    // The one that was removed no longer approves.
    const id = await ask()
    expect((await person(() => runApprove([id]), approveWith(first))).code).toBe(1)
  })

  it('refuses to add a passkey without a PIN or with another kind of key', async () => {
    const k = newKey()
    for (const more of [{ flags: 0x01 }, { alg: -257 }]) expect((await person(() => runPasskey(['add', 'x']), async (d, post) => void (await post(made(k, d.make!.challenge, more))))).code).toBe(1)
    expect((await person(() => runPasskey(['add', 'x']), async (_d, post) => void (await post(made(k, 'other'))))).code).toBe(1)
    expect(existsSync(join(dir, 'passkeys.json'))).toBe(false)
    expect((await run(entry, ['passkey', 'add', 'x'], '', {})).stderr).toContain('in a terminal')
  })

  it('also guards web allow, session reset and file edits, and a damaged list allows nothing', async () => {
    const k = newKey()
    await enroll(k)
    const no: Act = async (_d, post) => void (await post({ cancel: true }))
    expect([(await person(() => runWeb(['allow', 'docs.example.com']), no)).code, (await person(() => runWeb(['allow', 'docs.example.com']), approveWith(k))).code]).toEqual([1, 0])
    const web = JSON.stringify({ session_id: 's', tool_name: 'WebFetch', tool_input: { url: 'https://docs.example.com/' } })
    expect((await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], web, {})).code).toBe(0)
    const reset = () => dispatch(['session', 'reset', '--session', 's'])
    expect((await person(reset, no)).code).toBe(1)
    expect((await gate('npm test')).code).toBe(2)
    // File edits for a few minutes.
    const project = tempDir()
    const edit = (f: string) => run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed'], JSON.stringify({ session_id: 's', tool_name: 'Write', tool_input: { file_path: join(project, f), content: 'x' }, cwd: project }), {})
    const code = /approve ([0-9a-f]{8})/.exec((await edit('a.txt')).stderr)?.[1]
    expect((await person(() => runApprove([code!, '--edits', '5']), approveWith(k))).code).toBe(0)
    expect((await edit('b.txt')).code).toBe(0)
    expect((await person(reset, approveWith(k))).code).toBe(0)
    expect((await gate('npm test')).code).toBe(0)
    writeFileSync(join(dir, 'passkeys.json'), '[{"id":1}]')
    const r = await gate(RISKY)
    expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('passkeys is damaged')])
    expect((await person(() => runPasskey(['list']))).text).toContain('damaged')
  })

  describe('with a locked list', () => {
    const real = { ...lockPlace }
    let unpatched = ''
    let place = ''
    // The folder is fixed on purpose, so the test changes it in its own copy of the program.
    beforeEach(() => {
      place = join(tempDir(), 'locked')
      Object.assign(lockPlace, { dir: place, owner: process.getuid?.() ?? 0 })
      unpatched = readFileSync(entry, 'utf8')
      const patched = unpatched.replace(/var lockPlace = \{[^}]*\};/, () => `var lockPlace = ${JSON.stringify(lockPlace)};`)
      expect(patched).not.toBe(unpatched)
      writeFileSync(entry, patched)
    })
    afterEach(() => {
      Object.assign(lockPlace, real)
      writeFileSync(entry, unpatched)
    })
    const own = () => join(dir, 'passkeys.json')
    const command = (text: string): string[] => {
      const m = /passkey lock --account "([^"]+)" --list ([0-9a-f]{64}) --file "([^"]+)"/.exec(text)!
      return ['lock', '--account', m[1]!, '--list', m[2]!, '--file', m[3]!]
    }
    const lockWith = async (k: Key): Promise<string[]> => {
      const args = command((await person(() => runPasskey(['lock']), approveWith(k))).text)
      expect((await person(() => runPasskey(args))).code).toBe(0)
      return args
    }

    it('ignores what a program does to the person’s own file', async () => {
      const [k, thief] = [newKey(0x0d, 5), newKey()]
      await enroll(k)
      const mine = readFileSync(own(), 'utf8')
      k.count = 6
      await lockWith(k)
      expect((await person(() => runPasskey(['list']))).text).toMatch(/laptop[^]*Locked/)
      const jwk = thief.pub.export({ format: 'jwk' })
      const stolen = JSON.stringify([{ ...JSON.parse(mine)[0], id: thief.id.toString('base64url'), publicKeyJwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, signCount: 0 }])
      for (const change of [() => rmSync(own(), { force: true }), () => writeFileSync(own(), '[]'), () => writeFileSync(own(), stolen), () => writeFileSync(own(), 'nonsense')]) {
        change()
        const id = await ask()
        // No passkey at all, as with a typed code, and then the thief's.
        await gate(RISKY)
        const forged = await person(() => runApprove([id]), approveWith(thief))
        expect([forged.code, forged.pages, forged.text]).toEqual([1, 1, expect.stringContaining('not one of yours')])
        if (existsSync(join(dir, 'grants'))) for (const s of readdirSync(join(dir, 'grants'))) writeFileSync(join(dir, 'grants', s, `${id}.once`), JSON.stringify({ id, until: Date.now() + 60_000 }))
        expect((await gate(RISKY)).code).toBe(2)
        k.count++
        expect((await person(() => runApprove([id]), approveWith(k))).code).toBe(0)
        expect((await gate(RISKY)).code).toBe(0)
      }
      // The counter still goes up, so a copied key is noticed.
      const id = await ask()
      expect((await person(() => runApprove([id]), approveWith({ ...k, count: 6 }))).text).toContain('may have been copied')
    })

    it('accepts only the exact list the person signed', async () => {
      const [k, thief] = [newKey(), newKey()]
      expect((await person(() => runPasskey(['lock']))).text).toContain('no passkeys to lock')
      await enroll(k)
      expect((await person(() => runPasskey(['lock']), approveWith(thief))).code).toBe(1)
      let shown = ''
      const r = await person(() => runPasskey(['lock']), async (d, post) => {
        shown = d.text
        await post(signed(k, d.sign!.challenge))
      })
      expect(shown).toMatch(/laptop {2}[\w-]{16} {2}added/)
      const args = command(r.text)
      expect(args[2]).toBe(account())
      const good = readFileSync(own(), 'utf8')
      writeFileSync(own(), good.replace('laptop', 'other'))
      const changed = await person(() => runPasskey(args))
      expect([changed.code, changed.text, existsSync(place)]).toEqual([1, expect.stringContaining('nothing was changed'), false])
      writeFileSync(own(), good)
      expect((await person(() => runPasskey(args))).code).toBe(0)
      if (process.platform !== 'win32') expect([place, join(place, `${account()}.json`)].map((f) => statSync(f).mode & 0o777)).toEqual([0o755, 0o644])
      expect(readdirSync(place)).toEqual([`${account()}.json`])
      for (const bad of [['lock', '--account', '../x', ...args.slice(3)], ['lock', '--account', account()], ['unlock'], ['unlock', '--account', 'a/b']]) expect((await person(() => runPasskey(bad))).code, bad.join(' ')).toBe(2)
    })

    it('counts a later change only once an administrator accepts it, and can be undone', async () => {
      const [first, second] = [newKey(), newKey(0x05)]
      await enroll(first)
      await lockWith(first)
      const added = await person(() => runPasskey(['add', 'spare']), async (d, post) => {
        const a = await post(signed(first, d.sign!.challenge))
        await post(made(second, a.next!.challenge))
      })
      expect(added.text).toContain('counts only after')
      const id = await ask()
      expect((await person(() => runApprove([id]), approveWith(second))).code).toBe(1)
      expect((await person(() => runPasskey(command(added.text)))).code).toBe(0)
      expect((await person(() => runApprove([id]), approveWith(second))).code).toBe(0)
      expect((await gate(RISKY)).code).toBe(0)
      expect((await person(() => runPasskey(['unlock', '--account', account()]))).code).toBe(0)
      expect((await person(() => runPasskey(['list']))).text).not.toContain('Locked')
      expect((await person(() => runPasskey(['unlock', '--account', account()]))).text).toContain('no list is locked')
    })

    it('allows nothing when the locked list is damaged or someone else can change it', async () => {
      const k = newKey()
      await enroll(k)
      await lockWith(k)
      const file = join(place, `${account()}.json`)
      if (process.platform !== 'win32') {
        chmodSync(file, 0o666)
        expect((await gate(RISKY)).stderr).toContain('someone other than an administrator')
        chmodSync(file, 0o644)
      }
      writeFileSync(file, '{')
      const r = await gate(RISKY)
      expect([r.code, r.stderr]).toEqual([2, expect.stringContaining('passkeys is damaged')])
    })
  })

  it('shows the page only to this computer, at one address, without running what is on it', async () => {
    const k = newKey()
    await enroll(k)
    const id = await ask('git reset --hard "</script><img src=x onerror=alert(1)>"')
    await person(() => runApprove([id]), async (d, post, path) => {
      expect(d.text).toContain('</script><img')
      const page = await request(path, 'GET', {})
      expect(page.text).not.toContain('<img')
      expect(page.headers['content-security-policy']).toContain("default-src 'none'")
      expect((await request('/', 'GET', {})).status).toBe(404)
      expect((await request(path, 'GET', { host: `evil.example:${port}` })).status).toBe(404)
      expect((await request(path, 'POST', { origin: 'http://localhost:3000' }, '{}')).status).toBe(404)
      expect((await request(path, 'POST', {}, '{}')).status).toBe(404)
      await post({ cancel: true })
    })
    const taken = http.createServer().listen(port, '127.0.0.1')
    await new Promise((ok) => taken.on('listening', ok))
    const r = await person(() => runApprove([id]))
    taken.close()
    expect([r.code, r.pages, r.text]).toEqual([1, 0, expect.stringContaining('another program is using port')])
  })
})
