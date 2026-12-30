// SPDX-License-Identifier: Apache-2.0
// `airlock phone`: a page where a person allows one refused call from their phone. This computer serves it, on its own loopback
// address only. The person brings it to the phone through a private HTTPS address of their own, such as one from Tailscale. No
// server of AirLock's is involved. A phone can look with its cookie, but only its passkey allows a call, and the gate checks that
// signature again. With the same signature it can trust the named sites that a session read, for a few hours, or unlock a session for a few
// minutes, for what it has read until then. It can stop a session, and never starts a stopped one again or allows a change to an agent's
// own settings.
import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import type { StepUpChallenge } from '@airlock/tarmac'
import { MANIFEST, publicKey, push, pushAddress, WORKER } from './alert'
import { ASK_MINUTES, callParts, GRANT_MINUTES, signedCall, terminal, unchanged } from './approve'
import { err, GateError, oneLine, out } from './io'
import { visible } from './pin'
import { challengeAt, check, confirmed, handOver, localKeys, made, phoneKeys, runPasskey, type Site } from './passkey'
import { readPasskeys, writePasskeys } from './passkeylock'
import { icon, PAGE } from './phonepage'
import { drawn } from './qr'
import { privateAddress, TICK } from './setup'
import { keepTrust, nameable, shown, unlockable } from './trust'
import { answeredAsk, readAsk, readAsks, readPhones, stopSession, writeGrant, writePhones, type Ask, type Phone } from './state'

const MINUTE = 60_000
const PAIR_MINUTES = 5
const TRIES = 5
const COOKIE = '__Host-airlock'
const COOKIE_DAYS = 30
/** How many browsers of one phone stay signed in. */
const BROWSERS = 5
const MOST_CHALLENGES = 50
const MOST_PAST = 5
/** Shorter than at the computer, where the person sees more of what the agent does. */
const TRUST_HOURS = 4
const UNLOCK_MINUTES = 15

function port(): number {
  const n = Number(process.env.AIRLOCK_PHONE_PORT?.trim() || 47616)
  if (!Number.isInteger(n) || n < 1024 || n > 65535) throw new GateError('config', 'AIRLOCK_PHONE_PORT must be 1024 to 65535')
  return n
}

/** The page's address, as the phone sees it. A passkey belongs to its host, and a browser makes one only over HTTPS. */
export function siteOf(address: string): Site {
  let u: URL | undefined
  try {
    u = new URL(address)
  } catch {
    /* refused below */
  }
  if (!u || u.protocol !== 'https:' || u.username || u.password || u.pathname !== '/' || u.search || u.hash || !/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(u.hostname)) throw new GateError('usage', 'the address must be https:// and a host name, such as https://laptop.example.ts.net')
  return { rpId: u.hostname, origin: u.origin }
}

type Json = Record<string, unknown>
interface Reply extends Json {
  say?: string
}
/** Asks an address for a page. An object, so that a test can take its place. */
export const net = {
  async get(url: string): Promise<string | undefined> {
    try {
      const r = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(8000) })
      return r.ok ? await r.text() : undefined
    } catch {
      return
    }
  },
}
const CHECK_SECONDS = 20
/** The same for everyone, so they say nothing about this computer. */
let drawnIcon: Buffer | undefined
const FILES: Record<string, [type: string, text: () => string | Buffer]> = { '/sw.js': ['text/javascript', () => WORKER], '/app.webmanifest': ['application/manifest+json', () => MANIFEST], '/icon.png': ['image/png', () => (drawnIcon ??= icon())] }
interface Route {
  /** What GET / shows. Undefined for a stranger. */
  page: (cookie: string | undefined) => object | undefined
  get?: (path: string, cookie: string | undefined) => Promise<Reply> | undefined
  post: (path: string, body: Json, cookie: string | undefined) => Promise<{ reply: Reply; token?: string } | undefined>
}

/** Waits, but not once the page has closed. It leaves no listener behind, because the page may run all day. */
const rest = (server: Server, ms: number): Promise<void> =>
  new Promise((ok) => {
    const end = (): void => (clearTimeout(timer), void server.off('close', end), ok())
    const timer = setTimeout(end, ms)
    server.once('close', end)
  })

/**
 * Says when the person's address does not lead to this page, and when it does again. Someone who has left cannot see this, so it looks
 * at once, and then again and again while they are still there.
 */
async function watch(site: Site, server: Server, probe: string): Promise<void> {
  for (let worked: boolean | undefined; server.listening; ) {
    const works = (await net.get(`${site.origin}/${probe}`)) === JSON.stringify({ say: probe })
    if (!server.listening) return
    if (!works && worked !== false) out(`\nWARNING: ${site.origin} does not lead to this page now, so your phone cannot open it. With Tailscale, turn the address on in another terminal: tailscale serve --bg ${port()}\nThis checks again every ${CHECK_SECONDS} seconds.\n`)
    if (works && worked === false) out(`${site.origin} works now.\n`)
    worked = works
    await rest(server, CHECK_SECONDS * 1000)
  }
}

/** Listens on this computer only. Everything that does not come through the person's own address gets the same 404. */
async function listen(site: Site, route: Route): Promise<Server> {
  // Shows this computer that the address leads here, and not to something else.
  const probe = randomBytes(16).toString('hex')
  const { createServer } = await import('node:http')
  const host = new URL(site.origin).host
  const server = createServer((q: IncomingMessage, r: ServerResponse) => {
    const nonce = randomBytes(16).toString('base64')
    const head = { 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff', 'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin', 'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` }
    const none = (): void => void r.writeHead(404, { ...head, 'content-type': 'text/plain' }).end('Nothing here.')
    const json = (a: Reply, token?: string): void => void r.writeHead(200, { ...head, 'content-type': 'application/json', ...(token && { 'set-cookie': `${COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${COOKIE_DAYS * 86_400}` }) }).end(JSON.stringify(a))
    const path = q.url ?? ''
    // The host stops a web page that points a name of its own at this computer.
    if (q.headers.host !== host) return none()
    const cookie = q.headers.cookie?.split(/;\s*/).find((c) => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1)
    if (q.method === 'GET') {
      try {
        if (path === `/${probe}`) return json({ say: probe })
        const file = Object.hasOwn(FILES, path) ? FILES[path] : undefined
        if (file) return void r.writeHead(200, { ...head, 'content-type': file[0] }).end(file[1]())
        if (path !== '/') {
          const a = route.get?.(path, cookie)
          return void (a ? a.then(json, (e: Error) => (err(`airlock phone: ${oneLine(e.message)}\n`), r.writeHead(500, head).end())) : none())
        }
        const data = route.page(cookie)
        return data ? void r.writeHead(200, { ...head, 'content-type': 'text/html; charset=utf-8' }).end(PAGE(nonce, { rp: site.rpId, ...data })) : none()
      } catch (e) {
        err(`airlock phone: ${oneLine((e as Error).message)}\n`)
        return void r.writeHead(500, head).end()
      }
    }
    if (q.method !== 'POST' || q.headers.origin !== site.origin) return none()
    let body = ''
    q.on('data', (d) => (body += d).length > 100_000 && q.destroy())
    q.on('end', () => {
      Promise.resolve()
        .then(() => route.post(path, JSON.parse(body) as Json, cookie))
        .then((a) => (a ? json(a.reply, a.token) : none()), (e: Error) => json({ say: `Refused: ${e.message}. Nothing changed.` }))
    })
  })
  await new Promise<void>((ok, no) => {
    server.once('error', (e: NodeJS.ErrnoException) => no(new Error(e.code === 'EADDRINUSE' ? `another program is using port ${port()} on this computer; close it, or set AIRLOCK_PHONE_PORT` : e.code === 'EACCES' ? `this computer does not let programs use port ${port()}; set AIRLOCK_PHONE_PORT to another one` : e.message)))
    server.listen({ port: port(), host: '127.0.0.1', exclusive: true }, ok)
  })
  // After the instructions that the caller prints.
  setImmediate(() => void watch(site, server, probe))
  return server
}
const close = (s: Server): Promise<void> => new Promise((ok) => (s.close(() => ok()), s.closeAllConnections()))

const digest = (s: string): string => createHash('sha256').update(s).digest('hex')
const same = (a: string, b: string): boolean => timingSafeEqual(Buffer.from(digest(a)), Buffer.from(digest(b)))

/** A new cookie for this phone. Only its hash is kept. */
function admit(id: string): string {
  const token = randomBytes(32).toString('base64url')
  const phones = readPhones()
  const mine = phones.filter((p) => p.id === id).slice(1 - BROWSERS)
  writePhones([...phones.filter((p) => p.id !== id), ...mine, { id, token: digest(token) }])
  return token
}

/** The signed-in browser this cookie belongs to. Once its phone's passkey is removed, the cookie is worth nothing. */
function browserOf(cookie: string | undefined, site: Site): Phone | undefined {
  if (!cookie) return
  const hash = digest(cookie)
  const phone = readPhones().find((p) => p.token === hash)
  return phoneKeys(site).some((k) => k.id === phone?.id) ? phone : undefined
}
const phoneOf = (cookie: string | undefined, site: Site): string | undefined => browserOf(cookie, site)?.id
/** Where one browser gets its alerts from now on. Without an address, nowhere. */
const setPush = (token: string, address?: string): void => writePhones(readPhones().map(({ push: had, ...p }) => (p.token === token ? { ...p, ...(address && { push: address }) } : { ...p, ...(had && had !== address && { push: had }) })))

const WHY: Record<string, string> = {
  outside: 'This session has read outside content, which can carry hidden instructions.',
  destructive: 'This can change production or destroy work that is hard to get back.',
  unlisted: 'AirLock has no rule for this tool, so it cannot say what it does.',
  agent_settings: 'This changes the agent\'s own settings, which can switch AirLock off. You can allow it only at your computer.',
}
const APPS: Record<string, string> = { 'claude-code': 'Claude Code', codex: 'Codex', 'copilot-cli': 'Copilot', copilot: 'Copilot' }
const onPhone = (a: Ask): boolean => !(a.why ?? ['outside']).includes('agent_settings')
/** The refused calls that are still open. One whose text was changed afterwards is left out. */
const waiting = (): Ask[] => readAsks().filter((a) => !a.used && Date.now() - a.at <= ASK_MINUTES * MINUTE && unchanged(a)).sort((a, b) => b.at - a.at)

/** The page of a paired phone. */
export function approvals(site: Site, looked = new Map<string, number>()): Route {
  const open = new Map<string, { challenge: StepUpChallenge; until: number; trust?: { sources: string[]; until: number; marks?: string[] } }>()
  /** The person's last answers, for as long as this page runs. Kinds of call only, never what was in them. */
  const past: { say: string; yes: boolean; what: string; at: number }[] = []
  const answered = (ask: Ask, say: string, yes = false): void => {
    past.unshift({ say, yes, what: callParts(ask).what, at: Date.now() })
    past.length = Math.min(past.length, MOST_PAST)
  }
  /** What a person could trust, when outside content is all that stands in the way and AirLock can name every source of it. */
  const trustable = async (a: Ask): Promise<string[]> => ((a.why ?? ['outside']).join() === 'outside' ? nameable(a.session, a.cwd) : [])
  /** What a person could unlock for a few minutes, when trust is no help. `seal` stands for exactly what they saw. */
  const unlock = async (a: Ask): Promise<{ sources: string[]; marks: string[]; by: string[]; seal: string } | undefined> => {
    const u = (a.why ?? ['outside']).join() === 'outside' ? await unlockable(a.session, a.cwd) : undefined
    return u && { ...u, seal: digest(JSON.stringify([a.session, u.sources, u.marks])) }
  }
  const signins = new Map<string, StepUpChallenge>()
  const find = (id: unknown, mac: unknown): Ask => {
    const ask = typeof id === 'string' && /^[0-9a-f]{8}$/.test(id) ? readAsk(id) : undefined
    if (!ask || ask.mac !== mac || !waiting().some((a) => a.id === id)) throw new Error('this request has been answered or is too old')
    return ask
  }
  return {
    page: (cookie) => {
      const me = browserOf(cookie, site)
      return me ? { key: publicKey(), alerts: Boolean(me.push) } : phoneKeys(site).length ? { signin: true } : undefined
    },
    get: (path, cookie) => {
      const me = path === '/calls' ? browserOf(cookie, site) : undefined
      if (!me) return
      looked.set(me.token, Date.now())
      const card = async (a: Ask): Promise<object> => {
        const [why, trust, free] = [a.why ?? ['outside'], await trustable(a), await unlock(a)]
        const kind = why.includes('agent_settings') ? 'settings' : why.includes('destructive') ? 'danger' : why.includes('unlisted') ? 'unknown' : ''
        return { id: a.id, mac: a.mac, at: a.at, app: a.app && (APPS[a.app] ?? visible(a.app)), kind, ...callParts(a), why: why.map((w) => WHY[w]), can: onPhone(a), ...(trust.length && { trust: trust.map(shown), hours: TRUST_HOURS }), ...(free && { unlock: { seal: free.seal, minutes: UNLOCK_MINUTES, read: free.sources.map(shown), by: free.by.map(visible) } }) }
      }
      return Promise.all(waiting().map(card)).then((calls) => ({ calls, past }))
    },
    post: async (path, b, cookie) => {
      if (path === '/signin') {
        const ids = phoneKeys(site).map((k) => k.id)
        if (!ids.length) return
        if (b.signed === undefined) {
          const challenge = await challengeAt(site, { v: 1, kind: 'phone.signin', address: site.origin })
          signins.set(challenge.challenge, challenge)
          // Anyone who reaches the page can ask, so the oldest ones make room.
          if (signins.size > MOST_CHALLENGES) signins.delete(signins.keys().next().value!)
          return { reply: { challenge: challenge.challenge, ids } }
        }
        const asked = signins.get(String(b.challenge))
        signins.delete(String(b.challenge))
        if (!asked) throw new Error('it took too long. Try again')
        const proof = await check(asked, b.signed, phoneKeys(site))
        return { reply: { say: 'Signed in.', done: true }, token: admit(proof.credentialId) }
      }
      const phone = phoneOf(cookie, site)
      if (!phone) return
      if (path === '/push') {
        const { token } = browserOf(cookie, site)!
        if (b.off === true) {
          setPush(token)
          return { reply: { say: 'Alerts are off.', done: true } }
        }
        const address = pushAddress(b.address)
        // Prove it now, while the person is looking.
        const status = await push.send(address)
        if (status < 200 || status > 299) throw new Error(`the push service did not take a test alert (${status || 'no answer'})`)
        setPush(token, address)
        return { reply: { say: 'A test alert should arrive in a few seconds.', done: true } }
      }
      if (path === '/ask') {
        const ask = find(b.id, b.mac)
        if (!onPhone(ask)) throw new Error('this can only be allowed at your computer')
        const until = Date.now() + GRANT_MINUTES * MINUTE
        const sources = b.trust === undefined ? [] : await trustable(ask)
        // The person signs the names they saw, and no other.
        if (b.trust !== undefined && (!sources.length || JSON.stringify(b.trust) !== JSON.stringify(sources.map(shown)))) throw new Error('what this session has read has changed meanwhile. Look at it again')
        const free = b.unlock === undefined || b.trust !== undefined ? undefined : await unlock(ask)
        if (b.unlock !== undefined && free?.seal !== b.unlock) throw new Error('what this session has read has changed meanwhile. Look at it again')
        const trust = free ? { sources: free.sources, marks: free.marks, until: Date.now() + UNLOCK_MINUTES * MINUTE } : sources.length ? { sources, until: Date.now() + TRUST_HOURS * 60 * MINUTE } : undefined
        const challenge = await challengeAt(site, signedCall(ask.session, ask.mac, ask.id, until, trust))
        open.set(ask.id, { challenge, until, ...(trust && { trust }) })
        return { reply: { challenge: challenge.challenge, ids: [phone] } }
      }
      if (path === '/allow') {
        const asked = open.get(String(b.id))
        // One challenge, one answer.
        open.delete(String(b.id))
        const ask = asked && find(b.id, readAsk(String(b.id))?.mac)
        if (!ask) throw new Error('this request has been answered or is too old')
        const proof = await check(asked.challenge, b.signed, phoneKeys(site).filter((k) => k.id === phone))
        // Someone may have answered at the computer meanwhile.
        find(ask.id, ask.mac)
        const trust = asked.trust
        writeGrant(ask.session, ask.mac, { id: ask.id, until: asked.until, proof, ...(trust && { trust }) })
        if (trust) keepTrust(ask.session, { id: randomBytes(4).toString('hex'), ...trust, proof, call: { mac: ask.mac, id: ask.id, until: asked.until } }, trust.marks ? UNLOCK_MINUTES / 60 : TRUST_HOURS)
        const unlocked = trust?.marks !== undefined
        answered(ask, unlocked ? 'Unlocked' : trust ? 'Trusted' : 'Allowed', true)
        answeredAsk(ask)
        out(`Allowed from your phone: ${ask.id} (${oneLine(ask.tool)})${unlocked ? `. That session is unlocked for ${UNLOCK_MINUTES} minutes. To end it now: npx @victorydriveventures/airlock-mcp approve revoke` : trust ? `. Trusted in that session for up to ${TRUST_HOURS} hours: ${trust.sources.map(shown).join(', ')}` : ''}\n`)
        return { reply: { say: unlocked ? `Allowed, and unlocked for ${UNLOCK_MINUTES} minutes.` : trust ? 'Allowed, and trusted in this session.' : 'Allowed once.', done: true } }
      }
      if (path === '/deny') {
        const ask = find(b.id, b.mac)
        answered(ask, 'Denied')
        answeredAsk(ask, true)
        out(`Denied from your phone: ${ask.id} (${oneLine(ask.tool)})\n`)
        return { reply: { say: 'Denied.', done: true } }
      }
      if (path === '/stop') {
        const ask = find(b.id, b.mac)
        stopSession(ask.session, ask.id)
        answered(ask, 'Stopped')
        // Its other requests are answered with this.
        for (const a of waiting()) if (a.session === ask.session) answeredAsk(a, true)
        out(`Stopped from your phone: the agent that asked for ${ask.id} (${oneLine(ask.tool)}). To let it go on: npx @victorydriveventures/airlock-mcp session reset ${ask.id}\n`)
        return { reply: { say: 'Stopped. Unlock it at your computer when you are back.', done: true } }
      }
      return
    },
  }
}

const EVERY_MS = 2000
/** The page asks every 3 seconds while someone has it open. */
const LOOKING_MS = 7000
const ATTEMPTS = 3
/** Sends an alert for each new request to every browser that wants them, except one that has the page open. */
async function alertPhones(site: Site, server: Server, looked: ReadonlyMap<string, number>): Promise<void> {
  // What waited before the person started this is on the page, but no news.
  const before = new Set(waiting().map((a) => a.id))
  const told = new Map<string, Set<string>>()
  const failed = new Map<string, number>()
  while (server.listening) {
    try {
      const open = waiting().map((a) => a.id)
      for (const id of before) if (!open.includes(id)) before.delete(id)
      for (const p of readPhones()) {
        const key = phoneKeys(site).find((k) => k.id === p.id)
        if (!p.push || !key) continue
        // Once answered, the same call can be news again.
        const known = new Set([...(told.get(p.token) ?? [])].filter((id) => open.includes(id)))
        told.set(p.token, known)
        const news = open.filter((id) => !before.has(id) && !known.has(id))
        if (!news.length || Date.now() - (looked.get(p.token) ?? 0) < LOOKING_MS) continue
        const status = await push.send(p.push)
        const gone = status === 404 || status === 410
        const tries = (failed.get(p.token) ?? 0) + 1
        if (status >= 200 && status <= 299) out(`Sent an alert to ${key.name}.\n`)
        else if (gone) setPush(p.token)
        else if (tries < ATTEMPTS) {
          failed.set(p.token, tries)
          continue
        }
        if (status < 200 || status > 299) out(`WARNING: ${key.name} got no alert (${status || 'no answer'}). ${gone ? 'Its alerts have ended: open the page there and turn them on again.' : 'The request is on its page.'}\n`)
        failed.delete(p.token)
        news.forEach((id) => known.add(id))
      }
    } catch (e) {
      err(`airlock phone: ${oneLine((e as Error).message)}\n`)
    }
    await rest(server, EVERY_MS)
  }
}

const tunnel = (): string => `Your address has to lead to http://127.0.0.1:${port()} on this computer. Keep it private to your own devices. With Tailscale, for example: tailscale serve --bg ${port()}\n`

/** `sure`: the person has just made a passkey at this computer, a moment ago, which asked for the same finger, face or PIN. */
async function add(name: string, site: Site, guided = false, sure = false): Promise<void> {
  if (!localKeys().length) throw new Error('first add a passkey on this computer, so that a phone is never the only one: npx @victorydriveventures/airlock-mcp passkey add <name>')
  if (readPasskeys().some((k) => k.name === name)) throw new Error(`there is already a passkey called ${name}`)
  if (!sure) await confirmed({ v: 1, kind: 'phone.add', name, address: site.origin }, 'Pair a phone?', { facts: [['Phone', name], ['Address', site.origin]], means: 'From then on, this phone can answer your agents with its own passkey: allow a call once, trust the sites a session read for a few hours, unlock a session for 15 minutes, or stop an agent.' })
  const code = String(randomInt(1e8)).padStart(8, '0')
  const challenge = randomBytes(32).toString('base64url')
  let tries = 0
  let proven = false
  let end: (e?: Error) => void = () => undefined
  const over = new Promise<void>((ok, no) => (end = (e) => (e ? no(e) : ok())))
  over.catch(() => undefined)
  const server = await listen(site, {
    page: () => ({ pair: true }),
    post: async (path, b) => {
      if (path !== '/pair' || tries >= TRIES) return
      if (b.made === undefined) {
        if (!same(String(b.code), code)) {
          if (++tries >= TRIES) setTimeout(() => end(new Error('the code was wrong too often. Start again')), 150)
          return { reply: { say: 'That is not the code.' } }
        }
        proven = true
        return { reply: { say: 'Now make a passkey on this phone.', make: { challenge, name: `AirLock: ${name}` } } }
      }
      if (!proven) return
      // Good for one passkey, whatever comes of it.
      proven = false
      try {
        const { key } = made(b.made, challenge, name, site)
        const token = admit(key.id)
        writePasskeys([...readPasskeys(), { ...key, address: site.origin }])
        setTimeout(() => end(), 150)
        return { reply: { say: guided ? 'Paired. Opening AirLock ...' : 'Paired. Now start the page on your computer: airlock-mcp phone. This page then opens by itself.', done: true }, token }
      } catch (e) {
        setTimeout(() => end(e as Error), 150)
        throw e
      }
    },
  })
  const timer = setTimeout(() => end(new Error('nobody paired a phone in time')), PAIR_MINUTES * MINUTE)
  try {
    out(`${guided ? '' : `${tunnel()}\n`}Scan this with your phone's camera:\n\n${drawn(`${site.origin}/#${code}`)}\nOr, on your phone, open ${site.origin}\nand type this code: ${code.slice(0, 4)} ${code.slice(4)}\n\nWaiting up to ${PAIR_MINUTES} minutes ...\n`)
    await over
  } finally {
    clearTimeout(timer)
    await close(server)
  }
  out(guided ? `Paired ${name}.\n` : `Paired ${name}. Start the page whenever you step away, and leave it running: npx @victorydriveventures/airlock-mcp phone\n`)
  handOver()
}

async function serve(signal?: AbortSignal, guided = false): Promise<void> {
  const addresses = [...new Set(phoneKeys().map((k) => k.address!))]
  if (!addresses.length) throw new Error('no phone is paired. First: npx @victorydriveventures/airlock-mcp phone')
  if (addresses.length > 1) throw new Error(`your phones use different addresses, and one page has one address: ${addresses.join(', ')}`)
  const site = siteOf(addresses[0]!)
  const looked = new Map<string, number>()
  const server = await listen(site, approvals(site, looked))
  void alertPhones(site, server, looked)
  out(`${guided ? '' : tunnel()}\nOpen ${site.origin} on your phone. This computer has to stay awake. Ctrl+C stops it.\n`)
  await new Promise<void>((ok) => (signal?.addEventListener('abort', () => ok()), server.once('close', () => ok())))
  await close(server)
}

/** Everything a person needs once, in order. What is there already is left alone, so it can be run again. */
async function setup(name: string, signal?: AbortSignal): Promise<void> {
  out('Answer your agents from your phone. About five minutes, once. Ctrl+C stops at any time.\n\n1 of 4. A passkey on this computer\n')
  const had = localKeys().length > 0
  if (!had) {
    out('Your browser opens. Use your fingerprint, your face or your PIN.\n')
    if ((await runPasskey(['add', 'this-computer'])) !== 0) throw new Error('there is no passkey on this computer yet, so this stopped here. Run it again to try once more')
  }
  out(`${TICK} Ready.\n`)
  const site = siteOf(await privateAddress(port()))
  out('\n4 of 4. Pair your phone\n')
  const paired = phoneKeys()
  if (paired.some((k) => k.address === site.origin)) out(`${TICK} Paired already.\n`)
  else {
    if (paired.length) throw new Error(`you have a phone at another address, ${paired[0]!.address}, and one page has one address. Remove it first: npx @victorydriveventures/airlock-mcp passkey remove ${paired[0]!.name}`)
    if (had) out('First confirm it here, in the browser that opens.\n')
    await add(name, site, true, !had)
  }
  out(`\nDone. Your phone shows you how to turn on alerts.\nFrom now on, one command before you step away: npx @victorydriveventures/airlock-mcp phone\n`)
  await serve(signal, true)
}

const USAGE = 'expected: npx @victorydriveventures/airlock-mcp phone [setup [name] | add <name> --address <https address> | serve | list], with a name of up to 40 letters, digits, dots, dashes and underscores'
export async function runPhone(args: readonly string[], signal?: AbortSignal): Promise<number> {
  try {
    // Alone, it does what is needed: the setup once, and from then on the page.
    const [verb = phoneKeys().length ? 'serve' : 'setup', name = '', flag, address = ''] = args
    const adds = verb === 'add' && args.length === 4 && flag === '--address' && /^[\w.-]{1,40}$/.test(name)
    const sets = verb === 'setup' && args.length <= 2 && (args.length < 2 || /^[\w.-]{1,40}$/.test(name))
    if (!(adds || sets || ((verb === 'serve' || verb === 'list') && args.length <= 1))) throw new GateError('usage', USAGE)
    if (verb === 'list') {
      const keys = phoneKeys()
      out(keys.length ? keys.map((k) => `${k.name.padEnd(24)} ${visible(k.address!)}  added ${k.added.slice(0, 10)}\n`).join('') : 'No phone is paired.\n')
      return 0
    }
    const site = adds ? siteOf(address) : undefined
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    await (sets ? setup(name || 'my-phone', signal) : site ? add(name, site) : serve(signal))
    return 0
  } catch (e) {
    err(`airlock phone: ${oneLine((e as Error).message)}\n`)
    return e instanceof GateError ? 2 : 1
  }
}
