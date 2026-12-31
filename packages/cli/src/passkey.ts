// SPDX-License-Identifier: Apache-2.0
// `airlock passkey`, and the page on this computer where a person confirms something with one. A program can open a terminal of
// its own and type a code into it, but it cannot give a PIN, a face or a finger. The signature covers the exact action, a random
// value and a time limit, and the gate checks it again when the approval is used.
// Limit: a program running as the same person can show a page of its own, and change the list of passkeys
// unless an administrator locked it (passkeylock.ts): see SECURITY.md.
import { spawn } from 'node:child_process'
import { createPublicKey, randomBytes, createHash } from 'node:crypto'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { createStepUpChallenge, jwkThumbprint, verifyCounterSignature, verifyStepUp, type StepUpChallenge, type StepUpCounterSignature, type WebAuthnAssertion } from '@airlock/tarmac'
import { err, GateError, oneLine, out } from './io'
import { terminal } from './person'
import { visible } from './pin'
import { PAGE, type PasskeyPage, type Picks } from './passkeypage'
import { acceptList, ADMIN_WINDOW, adminCommand, fingerprint, isLocked, ownPasskeys, readPasskeys, removeLock, writeCount, writePasskeys } from './passkeylock'
import type { Passkey } from './state'

const RP = 'localhost'
const SECONDS = 120
function port(): number {
  const n = Number(process.env.AIRLOCK_PASSKEY_PORT?.trim() || 47615)
  if (!Number.isInteger(n) || n < 1024 || n > 65535) throw new GateError('config', 'AIRLOCK_PASSKEY_PORT must be 1024 to 65535')
  return n
}
const origin = (): string => `http://${RP}:${port()}`
/** Where a passkey signs. */
export interface Site {
  rpId: string
  origin: string
}
const here = (): Site => ({ rpId: RP, origin: origin() })
/** The passkeys that sign on this computer, and those of paired phones (phone.ts). Neither signs in the other's place. */
export const localKeys = (): Passkey[] => readPasskeys().filter((k) => k.address === undefined)
export const phoneKeys = (site?: Site): Passkey[] => readPasskeys().filter((k) => k.address !== undefined && (!site || k.address === site.origin))

/** Published ids of the programs that keep passkeys, only to tell the person where theirs is. */
const KEEPERS: Record<string, string> = {
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google Password Manager',
  'd3452668-01fd-4c12-926c-83a4204853aa': 'Microsoft Password Manager',
  '08987058-cadc-4811-b6e1-1f9af9d5dfa1': 'Windows Hello',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
}

/** Opens an address in the person's browser. An object, so that a test can take its place. */
export const browser = {
  open(url: string): void {
    const [command, args] = process.platform === 'win32' ? ['rundll32', ['url.dll,FileProtocolHandler', url]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]]
    spawn(command as string, args as string[], { stdio: 'ignore', detached: true }).on('error', () => undefined).unref()
  },
}

interface Answer {
  say: string
  done?: boolean
  /** How it ended, for the last page. */
  ok?: boolean
  title?: string
  next?: object
  /** What to sign now, after the person has chosen. */
  sign?: object
}
/** Shows one page, once, to this computer only. `answer` gets what the page sends, and settles the promise when it is over. */
async function serve<T>(shown: Omit<PasskeyPage, 'from' | 'names'> & { adds?: boolean }, answer: (body: Record<string, unknown>, end: (result: T | Error) => void) => Promise<Answer>, seconds = SECONDS): Promise<T> {
  // What the person typed, so that a page nobody asked for is easy to tell.
  const data: PasskeyPage = { ...shown, from: { command: visible(['airlock-mcp', ...process.argv.slice(2)].join(' ')), folder: visible(process.cwd()) }, names: localKeys().map((k) => savedAs(k.name)) }
  const [path, nonce, here] = [`/${randomBytes(24).toString('hex')}`, randomBytes(16).toString('base64'), origin()]
  // Loaded here, because the hooks run this file for every tool call and never open a page.
  const { createServer } = await import('node:http')
  return new Promise<T>((resolve, reject) => {
    const servers: Server[] = []
    let over = false
    const end = (result: T | Error): void => {
      if (over) return
      over = true
      clearTimeout(timer)
      // The last answer still has to reach the page. Only then is the port free for the next command.
      setTimeout(() => {
        const closed = servers.map((s) => new Promise<void>((ok) => (s.close(() => ok()), s.closeAllConnections())))
        void Promise.all(closed).then(() => (result instanceof Error ? reject(result) : resolve(result)))
      }, 150)
    }
    const timer = setTimeout(() => end(new Error('nobody answered in time')), seconds * 1000)
    const handle = (q: IncomingMessage, r: ServerResponse): void => {
      const head = { 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff', 'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin', 'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` }
      // The host stops a web page that points a name of its own at this computer.
      if (over || `http://${q.headers.host}` !== here || q.url !== path || (q.method !== 'GET' && !(q.method === 'POST' && q.headers.origin === here))) return void r.writeHead(404, head).end()
      if (q.method === 'GET') return void r.writeHead(200, { ...head, 'content-type': 'text/html; charset=utf-8' }).end(PAGE(nonce, { rp: RP, ms: seconds * 1000, ...data }))
      let body = ''
      q.on('data', (d) => (body += d).length > 100_000 && q.destroy())
      q.on('end', () => {
        const reply = (a: Answer): void => void r.writeHead(200, { ...head, 'content-type': 'application/json' }).end(JSON.stringify(a))
        Promise.resolve()
          .then(() => JSON.parse(body) as Record<string, unknown>)
          .then((b) => {
            if (b.cancel) {
              end(new Error('cancelled on the page'))
              return { title: 'Cancelled.', say: 'Nothing changed. You can close this page.', done: true }
            }
            if (b.failed) return { say: b.failed === 'NotSupportedError' ? 'This passkey cannot make the kind of signature AirLock needs (ES256). Try another one.' : 'That did not work, or you cancelled it. Nothing changed. You can try again.' }
            return answer(b, end)
          })
          .then(reply, (e: Error) => (reply({ title: 'That did not work.', say: `Refused: ${e.message}. Nothing changed. Your terminal says the same.`, done: true }), end(e)))
      })
    }
    // Both addresses that `localhost` can mean, so that no other program can answer on one of them.
    let ready = 0
    for (const host of ['127.0.0.1', '::1']) {
      const s = createServer(handle)
      servers.push(s)
      const up = (): void => {
        if (++ready < 2 || over) return
        out(`Opening ${here}${path} in your browser. Waiting up to ${seconds / 60} minutes ...\n`)
        if (process.env.SSH_CONNECTION) out(`You are connected over SSH. On the computer in front of you, run ssh -L ${port()}:localhost:${port()} with this machine's name, and open the address there.\n`)
        browser.open(here + path)
      }
      s.on('error', (e: NodeJS.ErrnoException) => (e.code === 'EADDRNOTAVAIL' || e.code === 'EAFNOSUPPORT' ? up() : end(new Error(e.code === 'EADDRINUSE' ? `another program is using port ${port()} on this computer; close it, or set AIRLOCK_PASSKEY_PORT` : e.message))))
      s.listen({ port: port(), host, exclusive: true }, up)
    }
  })
}

const REASONS: Record<string, string> = { challenge_expired: 'it took too long', signature_invalid: 'the signature is not valid', user_not_verified: 'no PIN, face or finger was checked', sign_count_regressed: 'the passkey may have been copied, because its counter went back' }
export async function check(challenge: StepUpChallenge, signed: unknown, keys = localKeys()): Promise<StepUpCounterSignature> {
  const a = signed as WebAuthnAssertion
  const key = keys.find((k) => k.id === a?.credentialId)
  if (!key) throw new Error('this passkey is not one of yours in AirLock')
  const r = await verifyStepUp(challenge, a, key)
  if (!r.ok) throw new Error(REASONS[r.code] ?? r.code)
  if (r.signCount !== key.signCount) writeCount(key.id, r.signCount)
  return r.counterSignature
}
const signing = (c: StepUpChallenge): object => ({ challenge: c.challenge, ids: localKeys().map((k) => k.id) })
export const challengeAt = (site: Site, action: object): Promise<StepUpChallenge> => createStepUpChallenge(action, { ...site, ttlSec: SECONDS })
const challengeFor = (action: object): Promise<StepUpChallenge> => challengeAt(here(), action)

export const hasPasskeys = (): boolean => readPasskeys().length > 0
export const hasPhone = (): boolean => phoneKeys().length > 0

/** What a person agrees to: the exact text, or named facts and what they mean. */
export type What = string | { facts: readonly (readonly [string, string])[]; means?: string }
export const inWords = (what: What): string => (typeof what === 'string' ? what : [what.facts.map(([k, v]) => `${k}: ${v}`).join('\n'), ...(what.means ? [what.means] : [])].join('\n\n'))
/** A person's first yes makes their passkey first. A code typed in a terminal does not count since 0.1.24: a program can type it too. */
async function firstPasskey(): Promise<void> {
  if (localKeys().length) return
  out('Approving takes a passkey, and you have none on this computer yet. Making one takes a moment, once: your fingerprint, your face or your PIN.\n')
  if ((await runPasskey(['add', 'this-computer'])) !== 0) throw new Error('there is no passkey on this computer yet, so nothing was allowed. Run this again to try once more')
  out('Now confirm what you came for.\n')
}
/** Asks the person to sign `action`. The page shows all of `what`. */
export async function confirmed(action: object, title: string, what: What): Promise<StepUpCounterSignature> {
  await firstPasskey()
  const facts = typeof what === 'string' ? {} : { facts: what.facts.map(([k, v]) => [k, visible(v)] as const), ...(what.means && { means: visible(what.means) }) }
  const challenge = await challengeFor(action)
  return serve<StepUpCounterSignature>({ title, lead: 'This is exactly what you agree to.', text: visible(inWords(what)), ...facts, button: 'Allow with my passkey', sign: signing(challenge) }, async (b, end) => {
    const proof = await check(challenge, b.signed)
    end(proof)
    return { ok: true, title: 'Allowed.', say: 'You can close this page and go back to your terminal.', done: true }
  })
}

const CHOOSING = 600
/** Lets the person choose on the page, and then sign exactly what they chose. `made` turns the choice into what is signed, or says what is wrong with it. */
export async function chosen<T>(page: { title: string; lead: string; button: string; pick: Picks }, make: (picked: { ticked?: unknown; typed?: unknown }) => { action: object; result: T }): Promise<{ proof: StepUpCounterSignature; result: T }> {
  let asked: { challenge: StepUpChallenge; result: T } | undefined
  return serve<{ proof: StepUpCounterSignature; result: T }>({ ...page, text: '' }, async (b, end) => {
    if (b.picked !== undefined) {
      asked = undefined
      let choice
      try {
        choice = make(b.picked as object)
      } catch (e) {
        return { say: `Not yet: ${(e as Error).message}.` }
      }
      asked = { challenge: await challengeFor(choice.action), result: choice.result }
      return { say: '', sign: signing(asked.challenge) }
    }
    if (!asked) throw new Error('nothing was chosen')
    const { challenge, result } = asked
    asked = undefined
    end({ proof: await check(challenge, b.signed), result })
    return { ok: true, title: 'All set.', say: 'You can close this page and go back to your terminal.', done: true }
  }, CHOOSING)
}

/** Whether one of the person's passkeys signed exactly this action, at AirLock's own address. Returns which one. */
export async function signedBy(action: object, proof: StepUpCounterSignature | undefined): Promise<string | undefined> {
  const key = proof && readPasskeys().find((k) => k.id === proof.credentialId)
  if (!key || proof.userVerified !== true) return
  const site = key.address === undefined ? here() : { rpId: new URL(key.address).hostname, origin: key.address }
  if (proof.rpId !== site.rpId || proof.origin !== site.origin) return
  // A phone allows single calls, answers questions, and takes up a suggestion to trust one site. Nothing else.
  if (key.address !== undefined && !['approve.call', 'answer.question', 'site.suggested'].includes(String((action as { kind?: unknown }).kind))) return
  return (await verifyCounterSignature(proof, key.publicKeyJwk, action)) ? proof.kid : undefined
}

const bytes = (v: unknown): Buffer => Buffer.from(String(v), 'base64url')
export function made(raw: unknown, challenge: string, name: string, site = here()): { key: Passkey; keeper: string } {
  const m = (raw ?? {}) as Record<string, unknown>
  const [client, auth] = [JSON.parse(bytes(m.client).toString()) as Record<string, unknown>, bytes(m.auth)]
  if (client.type !== 'webauthn.create' || client.challenge !== challenge || client.origin !== site.origin) throw new Error('the answer belongs to another request')
  const flags = auth[32] ?? 0
  if (auth.length < 55 || !auth.subarray(0, 32).equals(createHash('sha256').update(site.rpId).digest()) || !(flags & 1) || !(flags & 64)) throw new Error('the passkey gave no usable answer')
  if (!(flags & 4)) throw new Error(REASONS.user_not_verified)
  if (auth.subarray(55, 55 + auth.readUInt16BE(53)).toString('base64url') !== m.id) throw new Error('the passkey gave no usable answer')
  if (m.alg !== -7) throw new Error('this passkey does not make ES256 signatures')
  const jwk = createPublicKey({ key: bytes(m.key), format: 'der', type: 'spki' }).export({ format: 'jwk' })
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') throw new Error('this passkey does not make ES256 signatures')
  const id = auth.subarray(37, 53).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-')
  return { key: { id: m.id as string, name, publicKeyJwk: { kty: 'EC', crv: 'P-256', x: jwk.x!, y: jwk.y! }, signCount: auth.readUInt32BE(33), synced: (flags & 8) !== 0, added: new Date().toISOString() }, keeper: KEEPERS[id] ?? '' }
}

/** What a passkey is called in a password manager. */
const savedAs = (name: string): string => `AirLock: ${name}`
async function add(name: string): Promise<void> {
  const keys = readPasskeys()
  if (keys.some((k) => k.name === name)) throw new Error(`there is already a passkey called ${name}`)
  const challenge = randomBytes(32).toString('base64url')
  const make = { challenge, name: savedAs(name), ids: keys.map((k) => k.id) }
  // Whoever adds a passkey can approve from then on, so one that is there already has to agree.
  const old = keys.length ? await challengeFor({ v: 1, kind: 'passkey.add', name, challenge }) : undefined
  let agreed = old === undefined
  const lead = old ? 'First confirm with a passkey you already have. Then you create the new one.' : 'A passkey proves that it is you, and not a program, who approves something. Approvals need it.'
  const { key, keeper } = await serve<{ key: Passkey; keeper: string }>({ title: old ? 'Add another passkey' : 'Create your first passkey', adds: true, lead, text: `Name: ${name}`, facts: [['Name in AirLock', name], ['It can', 'Approve what AirLock stops, on this computer']], button: old ? 'Confirm with my passkey' : 'Create the passkey', ...(old ? { sign: signing(old) } : { make }) }, async (b, end) => {
    if (!agreed) {
      await check(old!, b.signed)
      agreed = true
      return { say: '', next: make }
    }
    const result = made(b.made, challenge, name)
    writePasskeys([...readPasskeys(), result.key])
    end(result)
    return { ok: true, title: 'Passkey created.', say: `${result.keeper ? `${result.keeper} keeps it as` : 'It is saved as'} “${savedAs(name)}”. You can close this page and go back to your terminal.`, done: true }
  })
  out(`Added ${name}${keeper && `, kept by ${keeper}`}. Approvals now need a passkey.\n`)
  out(key.synced ? 'It can be copied to your other devices through the account it is kept in, so protect that account well.\n' : 'It stays on the device that made it.\n')
  if (keys.length === 0) out('Add a second one as a spare: without any of your passkeys, you cannot approve or remove one.\n')
  handOver()
}

/** A change to a locked list counts once an administrator accepts it. */
export function handOver(): void {
  if (isLocked()) out(`Your list is locked, so this counts only after you run the next line in ${ADMIN_WINDOW}:\n\n  ${adminCommand(fingerprint(ownPasskeys()))}\n\n`)
}

/** Asks the person to sign the list, then prints the command for the administrator. */
async function lock(): Promise<void> {
  const keys = ownPasskeys()
  if (!keys.length) throw new Error('you have no passkeys to lock. Add one first: npx @victorydriveventures/airlock-mcp passkey add <name>')
  const list = fingerprint(keys)
  const lines = await Promise.all(keys.map(async (k) => `${k.name}  ${(await jwkThumbprint(k.publicKeyJwk)).slice(0, 16)}  added ${k.added.slice(0, 10)}${k.address ? `  on a phone, at ${k.address}` : ''}`))
  await confirmed({ v: 1, kind: 'passkey.lock', list }, 'Lock your list of passkeys?', { facts: [['Only these can approve from then on', lines.join('\n')]] })
  if (fingerprint(ownPasskeys()) !== list) throw new Error('the list changed while you were confirming it. Look at it first: npx @victorydriveventures/airlock-mcp passkey list')
  out(`Confirmed. Now run the next line in ${ADMIN_WINDOW}:\n\n  ${adminCommand(list)}\n\n`)
}

const ACCOUNT = /^[\w.%~()'-]{1,200}$/
const USAGE = 'expected: npx @victorydriveventures/airlock-mcp passkey (list | add <name> | remove <name> | lock | unlock --account <account>), with a name of up to 40 letters, digits, dots, dashes and underscores'
export async function runPasskey(args: readonly string[]): Promise<number> {
  try {
    const [verb, name = ''] = args
    const [, option, who = '', , list = '', , file = ''] = args
    const known = option === '--account' && ACCOUNT.test(who)
    const accept = verb === 'lock' && known && args.length === 7 && args[3] === '--list' && args[5] === '--file'
    const unlock = verb === 'unlock' && known && args.length === 3
    if (!(accept || unlock || ((verb === 'list' || verb === 'lock') && args.length === 1) || ((verb === 'add' || verb === 'remove') && args.length === 2 && /^[\w.-]{1,40}$/.test(name)))) throw new GateError('usage', USAGE)
    if (verb === 'list') {
      const keys = readPasskeys()
      if (!keys.length) out('No passkeys yet. Your first approval makes one.\n')
      for (const k of keys) out(`${k.name.padEnd(24)} ${k.synced ? 'can be copied to other devices' : 'stays on its device           '}  added ${k.added.slice(0, 10)}  ${(await jwkThumbprint(k.publicKeyJwk)).slice(0, 16)}${k.address ? '  on a phone' : ''}\n`)
      if (isLocked()) out('Locked: only an administrator can change this list.\n')
      return 0
    }
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    if (accept) acceptList(who, list, file)
    else if (unlock) removeLock(who)
    else if (verb === 'lock') await lock()
    else if (verb === 'add') await add(name)
    else {
      const key = readPasskeys().find((k) => k.name === name)
      if (!key) throw new Error(`there is no passkey called ${name}`)
      const last = readPasskeys().length === 1
      if (key.address === undefined && !last && localKeys().length === 1) throw new Error('this is your last passkey on this computer, and a phone cannot take its place. Remove your phones first: npx @victorydriveventures/airlock-mcp phone list')
      await confirmed({ v: 1, kind: 'passkey.remove', id: key.id }, 'Remove this passkey?', { facts: [['Name', name], ['Added', key.added.slice(0, 10)]], means: last ? 'This is your last one. The next approval asks you to make a new one first.' : 'It can then no longer approve anything in AirLock.' })
      writePasskeys(readPasskeys().filter((k) => k.id !== key.id))
      out(`Removed ${name}. The passkey itself is still in your password manager or on your key.\n`)
      handOver()
    }
    return 0
  } catch (e) {
    err(`airlock passkey: ${oneLine((e as Error).message)}\n`)
    return e instanceof GateError ? 2 : 1
  }
}
