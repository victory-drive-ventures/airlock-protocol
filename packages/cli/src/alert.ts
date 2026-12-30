// SPDX-License-Identifier: Apache-2.0
// Alerts for a paired phone, by Web Push. This computer sends them itself, to the push service of the phone's own browser: Apple's,
// Google's, Mozilla's or Microsoft's. An alert has no content. That service learns that this computer sent this phone an alert, and when,
// but never which command, project or agent it was about. The phone reads that from this computer, over the person's own address.
import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto'
import { readPushKey, writePushKey } from './state'

/** Only these. The phone names the address, and this computer must not send requests to just any. */
const SERVICES = /^(?:[a-z0-9-]+\.)*(?:push\.apple\.com|fcm\.googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com)$/
export function pushAddress(raw: unknown): string {
  const url = typeof raw === 'string' && raw.length <= 1000 && URL.canParse(raw) ? new URL(raw) : undefined
  if (!url || url.protocol !== 'https:' || url.port || url.username || url.password || !SERVICES.test(url.hostname)) throw new Error('this browser uses a push service that AirLock does not know')
  return url.href
}

function key(): JsonWebKey {
  const had = readPushKey()
  if (had) return had
  const made = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' })
  writePushKey(made)
  return made
}
/** What the browser ties its subscription to, so that nobody else can send to it. */
export function publicKey(): string {
  const { x, y } = key()
  return Buffer.concat([Buffer.from([4]), Buffer.from(x!, 'base64url'), Buffer.from(y!, 'base64url')]).toString('base64url')
}

const part = (v: object): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const HOURS_12 = 12 * 3600
/** The headers of an empty push message, signed as RFC 8292 says. The contact is AirLock's own page, not the person's address. */
export function headers(address: string): Record<string, string> {
  const claims = `${part({ typ: 'JWT', alg: 'ES256' })}.${part({ aud: new URL(address).origin, exp: Math.floor(Date.now() / 1000) + HOURS_12, sub: 'https://victorydriveventures.com/airlock/' })}`
  const signature = sign('sha256', Buffer.from(claims), { key: createPrivateKey({ key: key(), format: 'jwk' }), dsaEncoding: 'ieee-p1363' }).toString('base64url')
  return { ttl: '3600', urgency: 'high', authorization: `vapid t=${claims}.${signature}, k=${publicKey()}` }
}

/** Sends one empty message and returns the status, or 0 without an answer. An object, so that a test can take its place. */
export const push = {
  async send(address: string): Promise<number> {
    try {
      return (await fetch(address, { method: 'POST', headers: headers(address), redirect: 'error', signal: AbortSignal.timeout(10_000) })).status
    } catch {
      return 0
    }
  },
}

/** Runs in the phone's browser, also when the page is closed. */
export const WORKER = `self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()))
// The alert has no content. What it was about comes from the person's own computer, and without an answer from there it says the more urgent thing.
const about = async () => { try { return await (await fetch('/news', { signal: AbortSignal.timeout(4000) })).json() } catch { return { news: 'asks' } } }
self.addEventListener('push', (e) => e.waitUntil(about().then(({ news, project }) => news === 'finished'
  ? self.registration.showNotification('An agent has finished', { body: 'Open this to see what happened.', tag: 'airlock-done', icon: '/icon.png', data: '/#away' })
  : news === 'question'
  ? self.registration.showNotification('Your agent has a question', { body: project ? 'In ' + project + '. Open this to read it.' : 'Open this to read it.', tag: 'airlock-question', renotify: true, icon: '/icon.png', data: '/#asks' })
  : self.registration.showNotification('AirLock needs your answer', { body: 'Open this to see what your agent wants to do.', tag: 'airlock', renotify: true, icon: '/icon.png', data: '/#asks' }))))
self.addEventListener('notificationclick', (e) => {
  e.notification.close()
  const to = e.notification.data || '/'
  e.waitUntil(self.clients.matchAll({ type: 'window' }).then((w) => (w.length ? (w[0].postMessage(to), w[0].focus()) : self.clients.openWindow(to))))
})
`
export const MANIFEST = JSON.stringify({ name: 'AirLock', short_name: 'AirLock', start_url: '/', scope: '/', display: 'standalone', background_color: '#000503', theme_color: '#000503', icons: [{ src: '/icon.png', sizes: '512x512', type: 'image/png', purpose: 'any' }, { src: '/icon.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' }] })
