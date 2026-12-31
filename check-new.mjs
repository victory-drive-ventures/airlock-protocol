// SPDX-License-Identifier: Apache-2.0
// Checks what is new in 0.1.17: trusting a website with a passkey, and messages between two sessions.
//   node check-new.mjs [package.tgz]     (macOS or Linux, Node 20.19 or later, Python 3.9 or later)
// Without a file it installs the published version that check-version.cjs names.
// A stand-in plays the browser and the passkey: it reads AirLock's page and signs as WebAuthn does. Everything is in a temporary folder.
import { spawn, spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const { version } = createRequire(import.meta.url)('./check-version.cjs')
const [major, minor, patch] = version.split('-')[0].split('.').map(Number)
if (!process.argv[2] && major === 0 && minor === 1 && patch < 17) {
  console.log(`SKIP  AirLock ${version} does not have these yet`)
  process.exit(0)
}
const PACKAGE = process.argv[2] ? resolve(process.argv[2]) : `@victorydriveventures/airlock-mcp@${version}`
const root = mkdtempSync(join(realpathSync(tmpdir()), 'airlock new '))
const [bin, home, project, other, urls] = ['bin', 'home', 'my project', 'other', 'url.txt'].map((n) => join(root, n))
for (const d of [bin, home, project, other]) mkdirSync(d)
for (const d of [project, other]) spawnSync('git', ['init', '-q', d])
// AirLock opens the person's browser with one of these. This one only writes the address down.
for (const n of ['open', 'xdg-open']) {
  writeFileSync(join(bin, n), `#!/bin/sh\nprintf '%s' "$1" > "${urls}"\n`)
  chmodSync(join(bin, n), 0o755)
}
const env = { ...process.env, HOME: home, PATH: bin + delimiter + process.env.PATH, AIRLOCK_STATE_DIR: join(home, '.airlock') }
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms))
let failed = 0
let passed = 0
const expect = (what, got, wanted, more = '') => {
  const ok = got === wanted
  if (ok) passed++
  else failed++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}${ok ? '' : ` (expected ${wanted}, got ${got}) ${String(more).slice(0, 900)}`}`)
}

try {
  const setup = spawnSync('npm', ['install', '--silent', '--no-audit', '--no-fund', '--ignore-scripts', '--prefix', join(root, 'pkg'), PACKAGE], { encoding: 'utf8' })
  expect('the package installs', setup.status, 0, setup.stderr)
  const entry = join(root, 'pkg/node_modules/@victorydriveventures/airlock-mcp/dist/index.js')

  let n = 0
  const hook = (args, body) => {
    const r = spawnSync(process.execPath, [entry, ...args, '--agent', 'claude-code'], { cwd: body.cwd, env, input: JSON.stringify(body), encoding: 'utf8' })
    return { code: r.status, text: r.stdout + r.stderr }
  }
  // Asks the gate only: no command is run.
  const gate = (session_id, tool_name, tool_input, cwd = project) => hook(['gate', '--hook', 'pre-tool-use', '--fail-closed'], { hook_event_name: 'PreToolUse', session_id, cwd, tool_name, tool_input, tool_use_id: `t${++n}` })
  const read = (s, cwd, site = 'docs.example.com') => gate(s, 'WebFetch', { url: `https://${site}/a`, prompt: 'p' }, cwd)
  const build = (s, cwd) => gate(s, 'Bash', { command: 'npm run build' }, cwd)
  /** A new session reads the site and then runs a command. */
  const after = (cwd, site) => {
    const s = `site${++n}`
    read(s, cwd, site)
    return build(s, cwd).code
  }

  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const id = randomBytes(16)
  const sha = (b) => createHash('sha256').update(b).digest()
  const b64 = (b) => Buffer.from(b).toString('base64url')
  const answer = (d, origin) => {
    const client = (type, challenge) => Buffer.from(JSON.stringify({ type, challenge, origin }))
    if (d.make) {
      const auth = Buffer.concat([sha('localhost'), Buffer.from([0x4d]), Buffer.alloc(4), Buffer.alloc(16), Buffer.from([0, id.length]), id, Buffer.alloc(8)])
      return { made: { id: b64(id), client: b64(client('webauthn.create', d.make.challenge)), auth: b64(auth), key: b64(publicKey.export({ type: 'spki', format: 'der' })), alg: -7 } }
    }
    const c = client('webauthn.get', d.sign.challenge)
    const auth = Buffer.concat([sha('localhost'), Buffer.from([0x0d]), Buffer.alloc(4)])
    return { signed: { credentialId: b64(id), clientDataJSON: b64(c), authenticatorData: b64(auth), signature: b64(sign('sha256', Buffer.concat([auth, sha(c)]), privateKey)) } }
  }
  const ask = (url, method, body = '') =>
    new Promise((ok, no) => {
      const u = new URL(url)
      const q = http.request({ agent: false, host: '127.0.0.1', port: u.port, path: u.pathname, method, headers: { host: u.host, ...(body && { origin: u.origin }) } }, (r) => {
        let t = ''
        r.on('data', (d) => (t += d)).on('end', () => ok(t))
      })
      q.on('error', no).end(body)
    })
  /** A person runs a command in a terminal, and confirms on the page, or cancels there. */
  const person = async (args, confirm = true) => {
    writeFileSync(urls, '')
    const p = spawn('python3', [join(here, 'terminal.py'), process.execPath, entry, ...args], { cwd: project, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000 })
    let text = ''
    let code
    for (const s of [p.stdout, p.stderr]) s.on('data', (d) => (text += d))
    const end = new Promise((ok) => p.on('close', (c) => ok((code = c ?? -1))))
    const url = () => readFileSync(urls, 'utf8')
    for (let i = 0; i < 300 && code === undefined && !url(); i++) await wait(100)
    if (url()) {
      const d = JSON.parse(/id="data">(.*?)<\/script>/s.exec(await ask(url(), 'GET'))[1])
      await ask(url(), 'POST', JSON.stringify(confirm ? answer(d, new URL(url()).origin) : { cancel: true }))
    }
    return { code: await end, text }
  }

  // Since 0.1.24 this first offers to make a passkey. Cancelled here, so that the next step makes the first one.
  let r = await person(['trust', 'site', 'docs.example.com'], false)
  expect('trusting a website needs a passkey', r.code === 1 && /takes a passkey/.test(r.text), true, r.text)
  r = await person(['passkey', 'add', 'test'])
  expect('a passkey can be added', r.code, 0, r.text)
  expect('before trust, a command after the page is refused', after(project), 2)
  r = await person(['trust', 'site', 'docs.example.com'], false)
  expect('cancelling on the page trusts nothing', r.code === 1 && after(project) === 2, true, r.text)
  r = await person(['trust', 'site', 'docs.example.com', '--days', '1'])
  expect('the website can be trusted with the passkey', r.code, 0, r.text)
  expect('then a command after the page runs', after(project), 0)
  expect('not in another project', after(other), 2)
  expect('not after another website', after(project, 'other.example.org'), 2)
  r = await person(['trust', 'remove', 'docs.example.com'])
  expect('the trust can be ended', r.code === 0 && after(project) === 2, true, r.text)
  read('call', project)
  const code = / approve ([0-9a-f]{8})/.exec(build('call', project).text)?.[1]
  r = await person(['approve', String(code)])
  expect('one refused call can be approved with the passkey', r.code, 0, r.text)
  expect('it runs', build('call', project).code, 0)
  expect('only once', build('call', project).code, 2)

  const prompt = (session_id, text) => hook(['observe', '--hook', 'user-prompt-submit'], { hook_event_name: 'UserPromptSubmit', session_id, session_title: session_id, cwd: project, prompt: text })
  const send = (s, to, message) => gate(s, 'SendMessage', { to, summary: 'x', message })
  const arrives = (to, text) => prompt(to, `<cross-session-message from="uds:/tmp/x.sock" from-name="alice" from-mode="prompting">\n${text}\n</cross-session-message>`)
  prompt('alice', 'hello')
  prompt('bob', 'hello')
  expect('a session that read nothing can send a message', send('alice', 'bob', 'one').code, 0)
  arrives('bob', 'one')
  expect('the session that gets it stays unlocked', build('bob', project).code, 0)
  read('alice', project)
  r = send('alice', 'bob', 'two')
  expect('a locked session can send a message to a watched session', r.code, 0, r.text)
  expect('but not to one that AirLock does not watch', send('alice', 'nobody', 'two').code, 2)
  r = arrives('bob', 'two')
  expect('the person sees where it comes from', /docs\.example\.com/.test(r.text), true, r.text)
  r = build('bob', project)
  expect('the session that gets it is locked', r.code, 2, r.text)
  prompt('carol', 'hello')
  arrives('carol', 'nobody noted this one')
  expect('a message that AirLock did not see being sent locks the session', build('carol', project).code, 2)
  expect('an ordinary prompt goes through', prompt('bob', 'go on').code, 0)
} finally {
  rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 })
}
console.log(`${passed} passed, ${failed} failed`)
if (failed || passed !== 21) process.exitCode = 1
