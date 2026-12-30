// SPDX-License-Identifier: Apache-2.0
// A person at the computer: a terminal, a browser that opens AirLock's page, and a passkey that says yes there. Each state folder has a
// passkey of its own, made on the first yes, as for a new person.
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto'
import http from 'node:http'
import { vi } from 'vitest'
import { browser } from '../src/passkey'

interface Ask {
  sign?: { challenge: string }
  make?: { challenge: string }
  next?: { challenge: string }
}
const sha = (b: string | Buffer): Buffer => createHash('sha256').update(b).digest()
// The hooks check that a passkey signed at this address too, so it is the same for a whole test file. Other files run at the same time.
const port = 20_000 + Math.floor(Math.random() * 20_000)
process.env.AIRLOCK_PASSKEY_PORT = String(port)
const keys = new Map<string, { id: Buffer; key: KeyObject; pub: KeyObject }>()
function keyOf(dir: string) {
  const had = keys.get(dir)
  if (had) return had
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const made = { id: randomBytes(16), key: privateKey, pub: publicKey }
  keys.set(dir, made)
  return made
}

export interface Desk {
  code: number | null
  /** How many pages opened. */
  pages: number
}
/** Runs a command as that person. With `agree` false, the person cancels on the page. */
export async function atDesk(dir: string, command: () => Promise<number | null>, agree = true): Promise<Desk> {
  const before = { in: process.stdin.isTTY, out: process.stdout.isTTY, dir: process.env.AIRLOCK_STATE_DIR }
  const origin = `http://localhost:${port}`
  process.env.AIRLOCK_STATE_DIR = dir
  process.stdin.isTTY = process.stdout.isTTY = true
  const request = (path: string, method: string, body = ''): Promise<string> =>
    new Promise((done, fail) => {
      const q = http.request({ agent: false, host: '127.0.0.1', port, path, method, headers: { host: `localhost:${port}`, ...(body && { origin }) } }, (r) => {
        let text = ''
        r.on('data', (d) => (text += d)).on('end', () => done(text))
      })
      q.on('error', fail)
      q.end(body)
    })
  const k = keyOf(dir)
  const client = (type: string, challenge: string): Buffer => Buffer.from(JSON.stringify({ type, challenge, origin }))
  const made = (challenge: string): object => {
    const auth = Buffer.concat([sha('localhost'), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), Buffer.from([0, k.id.length]), k.id, Buffer.alloc(8)])
    return { made: { id: k.id.toString('base64url'), client: client('webauthn.create', challenge).toString('base64url'), auth: auth.toString('base64url'), key: k.pub.export({ type: 'spki', format: 'der' }).toString('base64url'), alg: -7 } }
  }
  const signed = (challenge: string): object => {
    const [c, auth] = [client('webauthn.get', challenge), Buffer.concat([sha('localhost'), Buffer.from([0x05]), Buffer.alloc(4)])]
    return { signed: { credentialId: k.id.toString('base64url'), clientDataJSON: c.toString('base64url'), authenticatorData: auth.toString('base64url'), signature: sign('sha256', Buffer.concat([auth, sha(c)]), k.key).toString('base64url') } }
  }
  let pages = 0
  let acting: Promise<void> | undefined
  const opened = vi.spyOn(browser, 'open').mockImplementation((url) => {
    pages++
    acting = (async () => {
      const { pathname } = new URL(url)
      let ask: Ask | undefined = JSON.parse(/<script type="application\/json" id="data">(.*?)<\/script>/s.exec(await request(pathname, 'GET'))![1]!) as Ask
      while (ask) {
        const make: { challenge: string } | undefined = ask.make ?? ask.next
        const body: object | undefined = !agree ? { cancel: true } : make ? made(make.challenge) : ask.sign ? signed(ask.sign.challenge) : undefined
        ask = body && (JSON.parse(await request(pathname, 'POST', JSON.stringify(body))) as Ask)
        if (!agree) return
      }
    })()
  })
  try {
    const code = await command()
    await acting
    return { code, pages }
  } finally {
    opened.mockRestore()
    ;[process.stdin.isTTY, process.stdout.isTTY] = [before.in, before.out]
    if (before.dir === undefined) delete process.env.AIRLOCK_STATE_DIR
    else process.env.AIRLOCK_STATE_DIR = before.dir
  }
}
