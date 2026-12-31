// SPDX-License-Identifier: Apache-2.0
// `airlock phone`: a page where a person allows one refused call from their phone. This computer serves it, on its own loopback
// address only. The person brings it to the phone through a private HTTPS address of their own, such as one from Tailscale. No
// server of AirLock's is involved. A phone can look with its cookie, but only its passkey allows a call, and the gate checks that
// signature again. With the same signature it can trust the named sites that a session read, for a few hours, or unlock a session for a few
// minutes, for what it has read until then. It can stop a session, and never starts a stopped one again or allows a change to an agent's
// own settings. While it runs, the phone also sees what each agent does and what happened meanwhile (see live.ts), and can stop any of
// them. All of that goes from this computer to the paired phone only, and is deleted when the page stops.
import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import type { StepUpChallenge } from '@airlock/tarmac'
import { MANIFEST, publicKey, push, pushAddress, WORKER } from './alert'
import { ASK_MINUTES, callParts, GRANT_MINUTES, signedCall, terminal, unchanged } from './approve'
import { err, GateError, oneLine, out } from './io'
import { endLive, giveAnswer, keepLive, reader, startLive, waitingQuestion, type Live } from './live'
import { visible } from './pin'
import { challengeAt, check, confirmed, handOver, localKeys, made, phoneKeys, runPasskey, type Site } from './passkey'
import { readPasskeys, writePasskeys } from './passkeylock'
import { icon, PAGE } from './phonepage'
import { signedAnswer } from './question'
import { drawn } from './qr'
import { awake, sleeps } from './awake'
import { receipts } from './receipts'
import { lookAround, privateAddress, TICK, type Found } from './setup'
import { DAYS, endTrust, named, signed, trustNow } from './sites'
import { decline, fromPhone, keepSite, projectName, siteName, suggestions, whyNow } from './suggest'
import { keepTrust, nameable, shown, unlockable } from './trust'
import { answeredAsk, closeAsk, readAsk, readAsks, readPhones, readTaint, stoppedBy, stopSession, writeAsk, writeGrant, writePhones, type Ask, type Phone, type SiteTrust } from './state'

const MINUTE = 60_000
const PAIR_MINUTES = 5
const TRIES = 5
const COOKIE = '__Host-airlock'
const COOKIE_DAYS = 30
/** How many browsers of one phone stay signed in. */
const BROWSERS = 5
const MOST_CHALLENGES = 50
const MOST_PAST = 5
const CLEARED = 'Cleared'
const MOST_ANSWERS = 100
/** Shorter than at the computer, where the person sees more of what the agent does. */
const TRUST_HOURS = 4
const UNLOCK_MINUTES = 15
/** How long a signed answer to a question counts. The agent's hook takes it within a second. */
const ANSWER_MINUTES = 2
/** Whoever is at the computer answers a question there first. An object, so that a test need not wait a minute. */
export const pace = { question: 60_000 }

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
  /** Whether anything answers there, whatever it says. */
  async answers(url: string): Promise<boolean> {
    try {
      return (await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(4000) })).status > 0
    } catch {
      return false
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
const setPush = (token: string, address?: string): void => writePhones(readPhones().map(({ push: had, done, ...p }) => (p.token === token ? { ...p, ...(address && { push: address, ...(done && { done }) }) } : { ...p, ...(had && had !== address && { push: had, ...(done && { done }) }) })))
/** Whether this browser also wants an alert when an agent has finished. */
const setDone = (token: string, on: boolean): void => writePhones(readPhones().map(({ done, ...p }) => ({ ...p, ...((p.token === token ? on : done) && { done: true as const }) })))

const WHY: Record<string, string> = {
  outside: 'This session has read outside content, which can carry hidden instructions.',
  destructive: 'This can change production or destroy work that is hard to get back.',
  unlisted: 'AirLock has no rule for this tool, so it cannot say what it does.',
  outside_walls: 'This command asks to run outside the walls: it can then reach any site and any file of yours.',
  agent_settings: 'This changes the agent\'s own settings, which can switch AirLock off. You can allow it only at your computer.',
}
const APPS: Record<string, string> = { 'claude-code': 'Claude Code', codex: 'Codex', 'copilot-cli': 'Copilot', copilot: 'Copilot' }
const onPhone = (a: Ask): boolean => !(a.why ?? ['outside']).includes('agent_settings')
/** The refused calls that are still open. One whose text was changed afterwards is left out. */
const waiting = (): Ask[] => readAsks().filter((a) => !a.used && Date.now() - a.at <= ASK_MINUTES * MINUTE && unchanged(a)).sort((a, b) => b.at - a.at)

/** The project is told to the phone by this computer, and never to the push service. */
type News = { news: 'asks' | 'finished' } | { news: 'question'; project: string }
/** What the page keeps for as long as it runs. */
export interface Away {
  readonly since: number
  /** The person's answers. Kinds of call only, never what was in them. */
  readonly answers: { say: string; yes: boolean; what: string; at: number }[]
  /** What the last alert to each browser was about. The alert itself has no content, so the phone asks for this. */
  readonly news: Map<string, News>
  readonly live: ReturnType<typeof reader>
  /** When this computer was asleep, and the phone could not reach it. */
  readonly slept: { from: number; to: number }[]
}
export const newAway = (): Away => ({ since: Date.now(), answers: [], news: new Map(), live: reader(), slept: [] })
const readLive = (away: Away): Promise<Live> => {
  const open = new Set(waiting().map((a) => a.session))
  return away.live.read((session) => open.has(session))
}

/** The questions that wait for the person now, with their text and choices when the phone can answer them. */
async function questions(away: Away): Promise<{ session: string; id: string; at: number; app?: string; project: string; folder?: string; outside: boolean; waiting: ReturnType<typeof waitingQuestion> }[]> {
  return (await readLive(away)).agents.flatMap(({ id: agent, asks, app, project, folder }) => {
    const session = asks && away.live.find(agent)
    return session ? [{ session, id: asks.id, at: asks.at, project, outside: readTaint(session).includes('UNTRUSTED_EXTERNAL'), waiting: waitingQuestion(session, asks.id), ...(app && { app }), ...(folder && { folder }) }] : []
  })
}

/** The page of a paired phone. */
export function approvals(site: Site, looked = new Map<string, number>(), away = newAway()): Route {
  const open = new Map<string, { challenge: StepUpChallenge; until: number; trust?: { sources: string[]; until: number; marks?: string[] } }>()
  const trusting = new Map<string, { challenge: StepUpChallenge; trust: SiteTrust }>()
  const suggested = async (id: unknown) => {
    const s = (await suggestions()).find((x) => x.id === id)
    if (!s) throw new Error('this is not suggested any more')
    return s
  }
  const picked = new Map<string, { challenge: StepUpChallenge; until: number; session: string; id: string; picks: number[]; project: string }>()
  const past = away.answers
  const answer = (what: string, say: string, yes = false): void => {
    past.unshift({ say, yes, what, at: Date.now() })
    past.length = Math.min(past.length, MOST_ANSWERS)
  }
  const answered = (ask: Ask, say: string, yes = false): void => answer(callParts(ask).what, say, yes)
  /** Nothing runs in this session until the person unlocks it at the computer. Its open requests are answered with this. */
  const halt = (session: string, code: string): void => {
    stopSession(session, code)
    for (const a of waiting()) if (a.session === session) answeredAsk(a, true)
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
  /** By the number of this one asking, which only its own hook and this page know. */
  /** Questions that a person took off their phone. They still wait at the computer. */
  const aside = new Set<string>()
  const findQuestion = async (nonce: unknown) => {
    const q = (await questions(away)).find((x) => x.waiting !== undefined && x.waiting.nonce === nonce)
    if (!q) throw new Error('this question has been answered, or nobody waits for it any more')
    return { ...q, waiting: q.waiting! }
  }
  return {
    page: (cookie) => {
      const me = browserOf(cookie, site)
      return me ? { key: publicKey(), alerts: Boolean(me.push), done: Boolean(me.done) } : phoneKeys(site).length ? { signin: true } : undefined
    },
    get: (path, cookie) => {
      const me = path === '/calls' || path === '/live' || path === '/news' || path === '/receipts' || path === '/sites' ? browserOf(cookie, site) : undefined
      if (!me) return
      // The phone's own worker asks this, with the page closed.
      if (path === '/news') return Promise.resolve({ ...(away.news.get(me.token) ?? { news: 'asks' }) })
      if (path === '/sites') return trustNow().then(async (held) => ({
        days: DAYS,
        could: (await suggestions(held)).map((s) => ({ id: s.id, name: siteName(s.origin), project: projectName(s.project), why: whyNow(s), again: s.ends !== undefined })),
        // One line for each place. The nearest end counts.
        trusted: [...new Set(held.map((h) => h.origin))].map((o) => held.filter((h) => h.origin === o)).map((hs) => ({ id: named(hs[0]!.origin), name: named(hs[0]!.origin) === 'docs' ? 'Official documentation' : siteName(hs[0]!.origin), projects: [...new Set(hs.map((h) => projectName(h.project)))].slice(0, 6), until: Math.min(...hs.map((h) => h.until)) })),
      }))
      if (path === '/receipts') return receipts().then((r) => ({ ...r }))
      if (path === '/live') return readLive(away).then((live) => ({ since: away.since, slept: away.slept, ...live, answers: past.slice(0, 30), answered: past.filter((p) => p.say !== CLEARED).length }))
      looked.set(me.token, Date.now())
      const card = async (a: Ask): Promise<object> => {
        const [why, trust, free] = [a.why ?? ['outside'], await trustable(a), await unlock(a)]
        const kind = why.includes('agent_settings') ? 'settings' : why.includes('destructive') || why.includes('outside_walls') ? 'danger' : why.includes('unlisted') ? 'unknown' : ''
        return { id: a.id, mac: a.mac, at: a.at, app: a.app && (APPS[a.app] ?? visible(a.app)), kind, ...callParts(a), why: why.map((w) => WHY[w]), can: onPhone(a), ...(trust.length && { trust: trust.map(shown), hours: TRUST_HOURS }), ...(free && { unlock: { seal: free.seal, minutes: UNLOCK_MINUTES, read: free.sources.map(shown), by: free.by.map(visible) } }) }
      }
      const asked = async (): Promise<object[]> => (await questions(away)).filter((q) => !aside.has(q.id)).map((q) => ({
        id: q.waiting?.nonce ?? q.id, at: q.at, app: q.app && (APPS[q.app] ?? visible(q.app)), project: q.project, folder: q.folder, outside: q.outside,
        // Without this, the phone says that there is a question, and the person answers at the computer.
        ...(q.waiting && { asked: q.waiting.asked.map((x) => ({ question: visible(x.question), options: x.options.map((o) => ({ label: visible(o.label), ...(o.about && { about: visible(o.about) }) })) })) }),
      }))
      return Promise.all([Promise.all(waiting().map(card)), asked()]).then(([calls, asks]) => ({ calls, asks, past: past.slice(0, MOST_PAST) }))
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
        if (typeof b.finished === 'boolean') {
          setDone(token, b.finished)
          return { reply: { say: b.finished ? 'You also get an alert when an agent finishes.' : 'You get an alert only when an agent needs you.', done: true } }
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
      // An answer to a question. It is signed like an approval, but as another kind, so neither can ever pass for the other.
      if (path === '/pick') {
        const q = await findQuestion(b.id)
        const picks = Array.isArray(b.picks) ? (b.picks as unknown[]) : []
        if (picks.length !== q.waiting.asked.length || !picks.every((p, i) => Number.isInteger(p) && q.waiting.asked[i]!.options[p as number])) throw new Error('pick one answer for each question')
        const until = Date.now() + ANSWER_MINUTES * MINUTE
        const challenge = await challengeAt(site, signedAnswer(q.session, q.waiting.nonce, q.id, picks as number[], until))
        picked.set(q.waiting.nonce, { challenge, until, session: q.session, id: q.id, picks: picks as number[], project: q.project })
        return { reply: { challenge: challenge.challenge, ids: [phone] } }
      }
      if (path === '/answer') {
        const given = picked.get(String(b.id))
        picked.delete(String(b.id))
        if (!given) throw new Error('this question has been answered, or nobody waits for it any more')
        const proof = await check(given.challenge, b.signed, phoneKeys(site).filter((k) => k.id === phone))
        // Someone may have answered at the computer meanwhile.
        await findQuestion(b.id)
        giveAnswer(given.session, String(b.id), { picks: given.picks, until: given.until, proof })
        answer(`A question in ${given.project}`, 'Answered', true)
        out(`Answered from your phone: a question in ${oneLine(given.project)}\n`)
        return { reply: { say: 'Answered.', done: true } }
      }
      if (path === '/deny') {
        const ask = find(b.id, b.mac)
        answered(ask, 'Denied')
        answeredAsk(ask, true)
        out(`Denied from your phone: ${ask.id} (${oneLine(ask.tool)})\n`)
        return { reply: { say: 'Denied.', done: true } }
      }
      // The requests that the person saw. This allows nothing, so it needs no passkey, like a no.
      if (path === '/clear') {
        const ids = Array.isArray(b.calls) ? (b.calls as Json[]) : []
        const named = Array.isArray(b.asks) ? (b.asks as unknown[]) : []
        const all = waiting(), asks = all.filter((a) => ids.some((c) => c?.id === a.id && c.mac === a.mac))
        // One that is gone already needs no more. One that is still there under another code is not what the person saw.
        if (!asks.length && (all.some((a) => ids.some((c) => c?.id === a.id)) || !(ids.length + named.length))) throw new Error('this request has changed. Look at it again')
        for (const a of asks) {
          closeAsk(a, 'cleared')
          answered(a, CLEARED)
        }
        if (named.length) for (const q of await questions(away)) if (named.includes(q.waiting?.nonce ?? q.id)) aside.add(q.id)
        if (asks.length) out(`Cleared from your phone, not allowed: ${asks.map((a) => a.id).join(', ')}\n`)
        return { reply: { say: 'Cleared. Nothing was allowed.', done: true } }
      }
      if (path === '/stop') {
        const ask = find(b.id, b.mac)
        halt(ask.session, ask.id)
        answered(ask, 'Stopped')
        out(`Stopped from your phone: the agent that asked for ${ask.id} (${oneLine(ask.tool)}). To let it go on: npx @victorydriveventures/airlock-mcp session reset ${ask.id}\n`)
        return { reply: { say: 'Stopped. Unlock it at your computer when you are back.', done: true } }
      }
      if (path === '/trust') {
        const s = await suggested(b.id), trust = fromPhone(s)
        const challenge = await challengeAt(site, signed(trust))
        trusting.set(s.id, { challenge, trust })
        return { reply: { challenge: challenge.challenge, ids: [phone] } }
      }
      if (path === '/trusted') {
        const asked = trusting.get(String(b.id))
        trusting.delete(String(b.id))
        if (!asked) throw new Error('it took too long. Try again')
        const proof = await check(asked.challenge, b.signed, phoneKeys(site).filter((k) => k.id === phone))
        const s = await suggested(b.id)
        keepSite({ ...asked.trust, proof })
        answer(`${siteName(s.origin)} in ${projectName(s.project)}`, 'Trusted', true)
        out(`Trusted from your phone for ${DAYS} days: ${named(s.origin)}, in ${oneLine(projectName(s.project))}. To end it: npx @victorydriveventures/airlock-mcp trust remove ${named(s.origin)}\n`)
        return { reply: { say: `Trusted for ${DAYS} days.`, done: true } }
      }
      // These two allow nothing, so they need no passkey.
      if (path === '/never') {
        const s = await suggested(b.id)
        decline(s.origin, [s.project])
        return { reply: { say: 'AirLock no longer suggests this.', done: true } }
      }
      if (path === '/untrust') {
        const had = (await trustNow()).filter((h) => named(h.origin) === b.id)
        if (!had.length || !endTrust(String(b.id))) throw new Error('this is not trusted any more')
        for (const h of had) decline(h.origin, [h.project])
        answer(siteName(had[0]!.origin), 'Trust ended')
        out(`No longer trusted, from your phone: ${oneLine(String(b.id))}\n`)
        return { reply: { say: 'No longer trusted.', done: true } }
      }
      // An agent that asked for nothing. Its page names it by the start of its session's hash.
      if (path === '/halt') {
        const session = away.live.find(b.id)
        if (!session) throw new Error('this agent is not on the page any more')
        if (stoppedBy(session) !== undefined) throw new Error('this agent is stopped already')
        const code = randomBytes(4).toString('hex')
        // So that `session reset <code>` finds the session, also before the agent tries anything.
        writeAsk({ id: code, session, mac: '', tool: 'stopped', text: '', at: Date.now(), used: true, denied: true })
        halt(session, code)
        const agent = (await readLive(away)).agents.find((a) => a.id === b.id)
        const name = `${APPS[agent?.app ?? ''] ?? 'An agent'} in ${agent?.project ?? 'a project'}`
        answer(name, 'Stopped')
        out(`Stopped from your phone: ${oneLine(name)}. To let it go on: npx @victorydriveventures/airlock-mcp session reset ${code}\n`)
        return { reply: { say: 'Stopped. Unlock it at your computer when you are back.', done: true } }
      }
      return
    },
  }
}

const clock = (at: number): string => new Date(at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
const EVERY_MS = 2000
/** The page asks every 3 seconds while someone has it open. */
const LOOKING_MS = 7000
const ATTEMPTS = 3
/** Sends an alert for each new request to every browser that wants them, except one that has the page open. */
async function alertPhones(site: Site, server: Server, looked: ReadonlyMap<string, number>, away: Away): Promise<void> {
  // What waited before the person started this is on the page, but no news.
  const before = new Set(waiting().map((a) => a.id))
  const told = new Map<string, Set<string>>()
  const failed = new Map<string, number>()
  /** The last finished turn of each session that this loop has seen. */
  let ends = new Map<string, number>()
  const asleep = sleeps(EVERY_MS)
  while (server.listening) {
    try {
      const nap = asleep()
      if (nap) {
        away.slept.push(nap)
        out(`\nThis computer was asleep from ${clock(nap.from)} to ${clock(nap.to)}. Your phone could not reach it then, and your agents stood still. Keep it plugged in, with the lid open.\n`)
      }
      keepLive()
      const now = away.live.finished()
      const finished = [...now].some(([s, at]) => ends.get(s) !== at)
      ends = now
      const calls = waiting().map((a) => a.id)
      const asked = (await questions(away)).filter((q) => Date.now() - q.at >= pace.question).map((q) => ({ id: `${q.session}:${q.at}`, project: q.project }))
      const open = [...calls, ...asked.map((q) => q.id)]
      for (const id of before) if (!open.includes(id)) before.delete(id)
      for (const p of readPhones()) {
        const key = phoneKeys(site).find((k) => k.id === p.id)
        if (!p.push || !key) continue
        // Once answered, the same call can be news again.
        const known = new Set([...(told.get(p.token) ?? [])].filter((id) => open.includes(id)))
        told.set(p.token, known)
        const news = open.filter((id) => !before.has(id) && !known.has(id))
        if (Date.now() - (looked.get(p.token) ?? 0) < LOOKING_MS) continue
        if (!news.length) {
          // Nobody has to act on this one, so it is sent once and never tried again.
          if (!finished || !p.done) continue
          away.news.set(p.token, { news: 'finished' })
          const sent = await push.send(p.push)
          if (sent >= 200 && sent <= 299) out(`Told ${key.name} that an agent has finished.\n`)
          continue
        }
        const question = asked.find((q) => news.includes(q.id))
        away.news.set(p.token, question && !news.some((id) => calls.includes(id)) ? { news: 'question', project: question.project } : { news: 'asks' })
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

/** The same as the phone's page, for the person who is back at the computer. */
async function summary(away: Away): Promise<string> {
  const { agents, ran, stopped } = await readLive(away)
  if (!agents.length && !away.answers.length) return ''
  const many = (n: number, one: string): string => `${n} ${one}${n === 1 ? '' : 's'}`
  const says: Record<string, string> = { stopped: 'you stopped it', waiting: 'needs you', asking: 'has a question', finished: 'finished', working: 'was working', long: 'was on one long step', quiet: 'went quiet' }
  return `\nWhile you were away, since ${clock(away.since)}: ${many(ran, 'step')} ran, AirLock stopped ${stopped}, you gave ${many(away.answers.length, 'answer')}.\n${agents.map((a) => `  ${(APPS[a.app ?? ''] ?? 'Agent').padEnd(12)} ${a.project}: ${says[a.state]}, ${many(a.ran, 'step')}${a.locked ? ', locked' : ''}\n`).join('')}`
}

async function serve(signal?: AbortSignal, guided = false): Promise<void> {
  const addresses = [...new Set(phoneKeys().map((k) => k.address!))]
  if (!addresses.length) throw new Error('no phone is paired. First: npx @victorydriveventures/airlock-mcp phone')
  if (addresses.length > 1) throw new Error(`your phones use different addresses, and one page has one address: ${addresses.join(', ')}`)
  const site = siteOf(addresses[0]!)
  const [looked, away] = [new Map<string, number>(), newAway()]
  const server = await listen(site, approvals(site, looked, away))
  // Only once the port is ours: another page may still run.
  startLive()
  void alertPhones(site, server, looked, away)
  const letSleep = await awake.start()
  out(`${guided ? '' : tunnel()}\nOpen ${site.origin} on your phone. Ctrl+C stops it.\n${letSleep ? 'Lock your screen. Your agent keeps working. You keep control.\nThis computer stays awake while this runs. Keep it plugged in, with the lid open.' : 'AirLock could not keep this computer awake. Turn off sleep in its settings while you are away.'}\n`)
  let end = (): void => undefined
  try {
    await new Promise<void>((ok) => {
      end = () => ok()
      process.once('SIGINT', end).once('SIGTERM', end)
      signal?.addEventListener('abort', end)
      server.once('close', end)
    })
    await close(server)
    out(await summary(away))
  } finally {
    letSleep?.()
    process.off('SIGINT', end).off('SIGTERM', end)
    endLive()
  }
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

/** Says what works, and what to do about the first thing that does not. */
async function look(): Promise<number> {
  const keys = phoneKeys()
  const found: Found[] = [localKeys().length ? { ok: true, what: 'This computer has a passkey.' } : { ok: false, what: 'This computer has no passkey.', fix: 'npx @victorydriveventures/airlock-mcp phone' }]
  found.push(keys.length ? { ok: true, what: `Paired: ${keys.map((k) => k.name).join(', ')}.` } : { ok: false, what: 'No phone is paired.', fix: 'npx @victorydriveventures/airlock-mcp phone' })
  const address = keys[0]?.address
  const road = lookAround(address, port())
  found.push(...road)
  // Any answer from the address with AirLock's own policy comes from this page.
  if (address && road.every((f) => f.ok)) {
    const here = await net.answers(`http://127.0.0.1:${port()}/`)
    const there = await net.get(`${address}/app.webmanifest`)
    if (there === MANIFEST) found.push({ ok: true, what: 'The page runs, and your address leads to it.' })
    else if (!here) found.push({ ok: false, what: 'The page does not run.', fix: 'Start it before you step away, and leave it running: npx @victorydriveventures/airlock-mcp phone' })
    else found.push({ ok: false, what: 'The page runs, but your address does not lead to it.', fix: `tailscale serve --bg ${port()}` })
  }
  const told = readPhones().filter((p) => p.push).map((p) => p.id)
  for (const k of keys) found.push(told.includes(k.id) ? { ok: true, what: `Alerts are on for ${k.name}.` } : { ok: false, what: `Alerts are off for ${k.name}.`, fix: 'Open the page on the phone and press Turn on alerts. On an iPhone, first add the page to the Home Screen and open it from there.' })
  const first = found.find((f) => !f.ok)
  out(`${found.map((f) => `${f.ok ? TICK : 'x'} ${f.what}\n`).join('')}\n${first ? `Do this first: ${first.fix}\nThen run this again: npx @victorydriveventures/airlock-mcp phone check\n` : 'Everything works. If your phone still cannot open the page, turn Tailscale off and on again on the phone.\n'}`)
  return first ? 1 : 0
}

const USAGE = 'expected: npx @victorydriveventures/airlock-mcp phone [setup [name] | check | add <name> --address <https address> | serve | list], with a name of up to 40 letters, digits, dots, dashes and underscores'
export async function runPhone(args: readonly string[], signal?: AbortSignal): Promise<number> {
  try {
    // Alone, it does what is needed: the setup once, and from then on the page.
    const [verb = phoneKeys().length ? 'serve' : 'setup', name = '', flag, address = ''] = args
    const adds = verb === 'add' && args.length === 4 && flag === '--address' && /^[\w.-]{1,40}$/.test(name)
    const sets = verb === 'setup' && args.length <= 2 && (args.length < 2 || /^[\w.-]{1,40}$/.test(name))
    if (!(adds || sets || ((verb === 'serve' || verb === 'list' || verb === 'check') && args.length <= 1))) throw new GateError('usage', USAGE)
    if (verb === 'list') {
      const keys = phoneKeys()
      out(keys.length ? keys.map((k) => `${k.name.padEnd(24)} ${visible(k.address!)}  added ${k.added.slice(0, 10)}\n`).join('') : 'No phone is paired.\n')
      return 0
    }
    if (verb === 'check') return await look()
    const site = adds ? siteOf(address) : undefined
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    await (sets ? setup(name || 'my-phone', signal) : site ? add(name, site) : serve(signal))
    return 0
  } catch (e) {
    err(`airlock phone: ${oneLine((e as Error).message)}\n`)
    return e instanceof GateError ? 2 : 1
  }
}
