// SPDX-License-Identifier: Apache-2.0
// What the phone shows. One file with no outside parts: no fonts, pictures or scripts from anywhere else. Everything that an agent wrote
// goes in as text, never as HTML. The buttons that say yes come after the whole call, so a person has seen all of it on the way there.
import { deflateSync } from 'node:zlib'

/** AirLock's mark: a chamber with an outer and an inner door. The doors move with what happens. */
export const MARK = '<svg class="mark" viewBox="0 0 120 120" aria-hidden="true"><circle class="halo" cx="60" cy="60" r="52"/><circle class="ring" cx="60" cy="60" r="46"/><rect class="outer" x="43" y="33" width="6" height="54" rx="3"/><rect class="inner" x="71" y="33" width="6" height="54" rx="3"/></svg>'

export const STYLE = String.raw`
:root{color-scheme:dark;--ink:#000503;--panel:#0b1512;--line:#ffffff24;--paper:#fbfbf6;--soft:#c3cfca;--mint:#21fbac;--butter:#f3f0ce;--coral:#ffab9b;--haze:#dfe9f7;--serif:ui-serif,"New York",Newsreader,Georgia,serif}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html{background:var(--ink)}
body{margin:0;color:var(--paper);font:17px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-text-size-adjust:100%;touch-action:manipulation}
main{max-width:34rem;min-height:100dvh;margin:0 auto;padding:calc(env(safe-area-inset-top) + 1rem) 1rem calc(env(safe-area-inset-bottom) + 1.5rem);display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:.6rem;font-weight:600;letter-spacing:-.01em}
header .mark{width:30px;height:30px}
#link{margin-left:auto;display:flex;align-items:center;gap:.5rem;font-size:14px;font-weight:500;color:var(--soft)}
#link::before{content:"";width:9px;height:9px;border-radius:50%;background:var(--mint)}
#link:empty{display:none}
#link.away::before{background:var(--coral)}
.mark .ring{fill:var(--panel);stroke:var(--paper);stroke-width:2.5}
.mark .halo{fill:none;stroke:var(--mint);stroke-width:1.5;opacity:0}
.mark rect{transition:transform .45s cubic-bezier(.3,1.5,.5,1)}
.mark .outer{fill:#ff8a75}.mark .inner{fill:var(--mint)}
h1{margin:0;font-size:2.35rem;line-height:1.04;font-weight:500;letter-spacing:-.035em;text-wrap:balance}
h1 em,h2 em{font-family:var(--serif);font-weight:400;letter-spacing:-.02em}
h2{margin:0;font-size:1.75rem;line-height:1.1;font-weight:500;letter-spacing:-.03em;text-wrap:balance}
p{margin:0}
#state{color:var(--soft);min-height:1.45em}
header+#state{padding-top:.6rem}
.calm{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:1.1rem;padding:2rem 0}
.calm .mark{width:min(52vw,210px);height:auto}
.calm.rest .halo{animation:breathe 4.5s ease-in-out infinite;transform-origin:center}
.calm p{color:var(--soft);max-width:26rem}
@keyframes breathe{0%,100%{opacity:.12;transform:scale(.97)}50%{opacity:.75;transform:scale(1.07)}}
.count{margin:1.6rem 0 .9rem}
article{color:var(--ink);background:var(--butter);border-radius:22px;padding:1.15rem;margin:0 0 1rem;animation:arrive .45s cubic-bezier(.2,1.2,.4,1) both}
article.danger{background:var(--coral)}article.unknown,article.settings{background:var(--haze)}
@keyframes arrive{from{opacity:0;transform:translateY(26px) scale(.97)}}
.from{display:flex;justify-content:space-between;gap:1rem;font-size:14px;font-weight:500}
article h2{margin:.55rem 0 .3rem}
.where{font-size:15px;overflow-wrap:anywhere}
.part{margin:.8rem 0 0}
.part b{display:block;font-size:13px;font-weight:600;margin:0 0 .3rem}
pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--ink);color:var(--paper);border-radius:13px;padding:.85rem .95rem}
.run pre{color:var(--mint)}.gone pre{color:#ffc9bd}.new pre{color:#b7f3d8}
.why{margin:.95rem 0 0;font-size:15.5px}
.why+.why{margin-top:.4rem}
button,input{font:inherit;min-height:56px;border-radius:16px;border:0}
button{width:100%;padding:.8rem 1.1rem;font-weight:600;color:var(--ink);background:var(--mint);cursor:pointer;transition:transform .12s,opacity .2s}
button:active{transform:scale(.97)}
button:disabled{opacity:.45}
button:focus-visible,input:focus-visible,pre:focus-visible{outline:3px solid #5a6fc4;outline-offset:3px}
.acts{display:grid;grid-template-columns:1fr 1.6fr;gap:.6rem;margin-top:1.1rem}
.acts>:only-child,.wide{grid-column:1/-1}
article button{background:var(--ink);color:var(--paper)}
article button.no,article button.wide{background:transparent;color:var(--ink);box-shadow:inset 0 0 0 1.5px #00050366}
article button.wide{font-size:15.5px;line-height:1.25}
article button.halt{color:var(--ink);min-height:44px;margin-top:.55rem;padding:.4rem;background:none;font-size:15px;font-weight:500;text-decoration:underline;text-underline-offset:3px}
.note{font-size:14px;line-height:1.4;margin-top:.55rem}
input{display:block;width:100%;text-align:center;font-size:1.7rem;letter-spacing:.22em;padding:.6rem;color:var(--paper);background:var(--panel);box-shadow:inset 0 0 0 1.5px var(--line)}
.form{width:100%;display:grid;gap:.8rem}
.panel{background:var(--panel);border-radius:18px;padding:1.05rem;margin-top:1rem}
.panel h3{margin:0 0 .35rem;font-size:1.05rem;font-weight:600}
.panel p,.panel li{color:var(--soft);font-size:15.5px}
.panel button{margin-top:.8rem}
.panel button.quiet{min-height:44px;padding:.4rem;background:none;color:var(--soft);font-size:15px;font-weight:500;text-decoration:underline;text-underline-offset:3px;margin-top:.3rem}
ol,ul{margin:.3rem 0 0;padding:0 0 0 1.25rem}li{margin:.35rem 0}
.past ul{list-style:none;padding:0}
.past li{display:flex;gap:.7rem;margin:0;padding:.6rem 0}.past li+li{border-top:1px solid var(--line)}
.past span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--paper)}
.past b{font-weight:600}.past .yes b{color:var(--mint)}.past .no b{color:var(--coral)}
#moment{position:fixed;inset:0;z-index:2;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1.4rem;text-align:center;padding:2rem;background:var(--ink);animation:fade .18s both}
#moment[hidden]{display:none}
#moment .mark{width:min(60vw,240px);height:auto}
#moment.yes .outer{animation:left .6s .12s cubic-bezier(.3,1.5,.5,1) forwards}#moment.yes .inner{animation:right .6s .12s cubic-bezier(.3,1.5,.5,1) forwards}
#moment.yes .halo{animation:burst .8s .25s ease-out forwards;transform-origin:center}
#moment.no .outer{animation:right2 .4s .1s cubic-bezier(.3,1.5,.5,1) forwards}#moment.no .inner{animation:left2 .4s .1s cubic-bezier(.3,1.5,.5,1) forwards}
#moment.no .halo{stroke:#ff8a75;animation:burst .6s .35s ease-out forwards;transform-origin:center}
@keyframes fade{from{opacity:0}}
@keyframes left{to{transform:translateX(-20px)}}@keyframes right{to{transform:translateX(20px)}}
@keyframes right2{to{transform:translateX(11px)}}@keyframes left2{to{transform:translateX(-11px)}}
@keyframes burst{0%{opacity:1;transform:scale(.88)}100%{opacity:0;transform:scale(1.13)}}
@media (prefers-reduced-motion:reduce){*,*::before{animation:none!important;transition:none!important}}
`

const SCRIPT = String.raw`
const d = JSON.parse(document.getElementById('data').textContent), $ = (id) => document.getElementById(id)
const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
const text = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const el = (tag, words, more) => Object.assign(document.createElement(tag), { textContent: words }, more)
const box = (tag, name, ...inside) => { const b = el(tag, '', { className: name }); b.append(...inside); return b }
const title = (tag, plain, slanted) => { const h = el(tag, plain + ' '); h.append(el('em', slanted)); return h }
const mark = () => document.querySelector('header .mark').cloneNode(true)
const say = (words) => { $('state').textContent = words }
const buzz = (p) => { try { navigator.vibrate && navigator.vibrate(p) } catch {} }
const post = async (path, body) => (await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).json()
const key = (id) => ({ type: 'public-key', id: bytes(id) })
const sign = async (ch) => {
  const r = await navigator.credentials.get({ publicKey: { challenge: bytes(ch.challenge), rpId: d.rp, allowCredentials: ch.ids.map(key), userVerification: 'required', timeout: 120000 } })
  return { credentialId: text(r.rawId), clientDataJSON: text(r.response.clientDataJSON), authenticatorData: text(r.response.authenticatorData), signature: text(r.response.signature) }
}
const online = (yes) => { $('link').textContent = yes ? 'Connected' : 'Computer away'; $('link').className = yes ? '' : 'away' }
const ready = async () => { try { if ((await fetch('/calls')).ok) location.reload() } catch {} }
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms))
if (d.pair) {
  const code = el('input', '', { inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 8, placeholder: '00000000' }), go = el('button', 'Next'), form = box('div', 'form', code, go)
  code.setAttribute('aria-label', 'Code')
  $('body').append(box('div', 'calm rest', mark(), title('h1', 'Take your agents', 'with you.'), $('state'), form))
  say('Type the code that your computer shows.')
  let make, busy = false
  const next = async () => {
    if (busy) return
    busy = go.disabled = true
    try {
      if (!make) {
        const a = await post('/pair', { code: code.value.trim() })
        make = a.make
        if (make) { code.remove(); go.textContent = 'Create a passkey'; say('Your computer knows this phone now. One more tap, with your face, finger or PIN.') } else { say(a.say); code.value = '' }
      } else {
        const c = await navigator.credentials.create({ publicKey: { challenge: bytes(make.challenge), rp: { id: d.rp, name: 'AirLock' }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: make.name, displayName: make.name }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], authenticatorSelection: { userVerification: 'required' }, timeout: 120000 } })
        const a = await post('/pair', { made: { id: text(c.rawId), client: text(c.response.clientDataJSON), auth: text(c.response.getAuthenticatorData()), key: text(c.response.getPublicKey()), alg: c.response.getPublicKeyAlgorithm() } })
        say(a.say); if (a.done) { buzz(30); go.remove(); setInterval(ready, 1500) }
      }
    } catch { say('That did not work. You can try again.') }
    busy = go.disabled = false
  }
  go.onclick = next
  code.oninput = () => { code.value = code.value.replace(/\D/g, ''); if (code.value.length === 8) next() }
  // From the QR code. What comes after # stays in this browser, and goes from its history here.
  const scanned = /^#(\d{8})$/.exec(location.hash)
  if (scanned) { code.value = scanned[1]; history.replaceState(null, '', '/'); next() }
} else if (d.signin) {
  const go = el('button', 'Sign in')
  $('body').append(box('div', 'calm rest', mark(), title('h1', 'Welcome', 'back.'), $('state'), box('div', 'form', go)))
  say('Use the passkey that this phone made when you paired it.')
  go.onclick = async () => {
    go.disabled = true
    try {
      const ch = await post('/signin', {}), a = await post('/signin', { challenge: ch.challenge, signed: await sign(ch) })
      if (a.done) return location.reload()
      say(a.say)
    } catch { say('That did not work, or you cancelled it. You can try again.') }
    go.disabled = false
  }
} else {
  online(true)
  const words = (h, t, ...more) => $('alerts').replaceChildren(box('section', 'panel', el('h3', h), ...(t ? [el('p', t)] : []), ...more))
  const button = (t, act, quiet) => { const b = el('button', t, { className: quiet ? 'quiet' : '' }); b.onclick = async () => { b.disabled = true; try { await act() } catch { words('Alerts', 'That did not work. Reload the page to try again.') } }; return b }
  const on = (t) => words('Alerts are on', t, button('Turn alerts off', async () => {
    const r = await navigator.serviceWorker.getRegistration(), s = r && await r.pushManager.getSubscription()
    if (s) await s.unsubscribe()
    await post('/push', { off: true }); off()
  }, true))
  const off = () => words('Put your phone away', 'Get an alert when an agent needs you. It never says which command.', button('Turn on alerts', async () => {
    if (await Notification.requestPermission() !== 'granted') return words('Alerts', 'This phone does not let AirLock show alerts. You can change that in its settings.')
    await navigator.serviceWorker.register('/sw.js')
    const r = await navigator.serviceWorker.ready, old = await r.pushManager.getSubscription()
    if (old) await old.unsubscribe()
    const s = await r.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bytes(d.key) })
    const a = await post('/push', { address: s.endpoint })
    a.done ? on(a.say) : words('Alerts', a.say)
  }))
  if (navigator.standalone === false) words('Get alerts on this iPhone or iPad', '', box('ol', '', el('li', 'Tap Share, then Add to Home Screen.'), el('li', 'Open AirLock from there and sign in.'), el('li', 'Press Turn on alerts.')))
  else if (!('serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window)) words('Alerts', 'This browser cannot show alerts. Leave this page open to see new requests.')
  else if (d.alerts && Notification.permission === 'granted') on('They never say which command.')
  else off()
  let busy = false, last = ''
  /** The doors say what happened, before the words do. */
  const moment = async (yes, plain, slanted) => {
    $('moment').className = yes ? 'yes' : 'no'
    $('moment').replaceChildren(mark(), title('h1', plain, slanted))
    $('moment').hidden = false
    buzz(yes ? 30 : [25, 60, 25])
    await wait(1250)
    $('moment').hidden = true
  }
  const DONE = { '/allow': [true, 'Allowed.', 'Off it goes.'], '/deny': [false, 'Denied.', 'Not today.'], '/stop': [false, 'Stopped.', 'It waits for you.'] }
  const act = async (c, path, buttons, more) => {
    busy = true; buttons.forEach((b) => { b.disabled = true }); say('')
    let a
    try {
      if (path === '/allow') {
        const ch = await post('/ask', { id: c.id, mac: c.mac, ...more })
        a = ch.challenge ? await post('/allow', { id: c.id, signed: await sign(ch) }) : ch
      } else a = await post(path, { id: c.id, mac: c.mac })
      if (a.done) await moment(...DONE[path])
      else say(a.say)
    } catch { say('That did not work, or you cancelled it. Nothing changed.') }
    busy = false; last = ''; await look()
    if (!a || !a.done) scrollTo(0, 0)
  }
  const ago = (at) => { const m = Math.floor((Date.now() - at) / 60000); return m < 1 ? 'just now' : m + ' min ago' }
  const card = (c) => {
    const b = box('article', c.kind, box('div', 'from', el('span', c.app || 'Your agent'), el('time', ago(c.at), { at: c.at })), el('h2', c.what))
    if (c.folder) b.append(el('p', 'in ' + c.folder, { className: 'where' }))
    for (const p of c.parts) b.append(box('div', 'part ' + p.kind, ...(p.kind === 'run' ? [] : [el('b', p.name)]), el('pre', p.text, { tabIndex: 0 })))
    b.append(...c.why.map((w) => el('p', w, { className: 'why' })))
    const yes = el('button', 'Allow once'), no = el('button', 'Deny', { className: 'no' }), halt = el('button', 'Stop this agent', { className: 'halt' })
    const more = c.can && c.trust ? el('button', 'Allow and trust ' + c.trust.join(', '), { className: 'wide' }) : undefined
    const all = [yes, no, halt, ...(more ? [more] : [])]
    yes.onclick = () => act(c, '/allow', all); no.onclick = () => act(c, '/deny', all)
    if (more) more.onclick = () => act(c, '/allow', all, { trust: c.trust })
    const free = c.can && c.unlock ? el('button', 'Unlock for ' + c.unlock.minutes + ' minutes', { className: 'wide' }) : undefined
    if (free) {
      all.push(free)
      free.onclick = () => {
        busy = true
        const u = c.unlock, sure = el('button', 'Unlock for ' + u.minutes + ' minutes'), back = el('button', 'Go back', { className: 'no' })
        sure.onclick = () => act(c, '/allow', [sure, back], { unlock: u.seal }); back.onclick = () => { busy = false; last = ''; look() }
        const list = (name, xs) => xs.length ? [box('div', 'part', el('b', name), el('pre', xs.slice(0, 12).join('\n') + (xs.length > 12 ? '\nand ' + (xs.length - 12) + ' more' : ''), { tabIndex: 0 }))] : []
        b.replaceChildren(title('h2', 'Unlock', 'this session?'), ...list('It read', u.read), ...list('It also read something AirLock cannot name, with', u.by),
          el('p', 'For ' + u.minutes + ' minutes it can run commands, change files and send data without asking. If any of this text was hostile, it can steer your agent in that time.', { className: 'why' }),
          el('p', 'It locks again when it reads something new, except from the places named here. Commands that can destroy work still ask.', { className: 'note' }), box('div', 'acts', back, sure))
        scrollTo(0, 0)
      }
    }
    halt.onclick = () => {
      // A slip here would cost the person the rest of the session.
      busy = true
      const sure = el('button', 'Yes, stop it'), back = el('button', 'Go back', { className: 'no' })
      sure.onclick = () => act(c, '/stop', [sure, back]); back.onclick = () => { busy = false; last = ''; look() }
      b.replaceChildren(title('h2', 'Stop', 'this agent?'), el('p', 'It can do nothing more until you unlock it at your computer. A command that already runs is not cut off.', { className: 'why' }), box('div', 'acts', back, sure))
    }
    b.append(box('div', 'acts', no, ...(c.can ? [yes] : []), ...(more ? [more] : []), ...(free ? [free] : [])))
    if (more) b.append(el('p', 'With trust, it stops asking because of that, in this session, for up to ' + c.hours + ' hours. Text from there can then steer your agent, so trust only a place you know.', { className: 'note' }))
    b.append(halt)
    return b
  }
  const look = async () => {
    if (busy || document.hidden) return
    let a
    try {
      const r = await fetch('/calls')
      // The phone was removed, or this computer now shows another page.
      if (r.status === 404) return location.reload()
      a = await r.json()
    } catch { online(false); say('Your computer does not answer. It may be asleep.'); last = ''; return }
    if (busy || !a.calls) return
    if ($('link').className) { online(true); say('') }
    for (const t of document.querySelectorAll('time')) t.textContent = ago(t.at)
    const now = JSON.stringify(a)
    if (now === last) return
    const fresh = a.calls.some((c) => !last.includes(c.id))
    if (last && fresh) buzz(40)
    last = now
    const n = a.calls.length
    document.title = n ? '(' + n + ') AirLock' : 'AirLock'
    const past = a.past.length ? [box('section', 'panel past', el('h3', 'Your answers'), box('ul', '', ...a.past.map((p) => box('li', p.yes ? 'yes' : 'no', el('b', p.say), el('span', p.what), el('time', ago(p.at), { at: p.at })))))] : []
    $('alerts').hidden = n > 0
    $('body').replaceChildren(...(n ? [box('div', 'count', title('h1', n === 1 ? 'One thing' : n + ' things', n === 1 ? 'needs you.' : 'need you.')), ...a.calls.map(card)] : [box('div', 'calm rest', mark(), title('h1', 'Nothing needs you.', 'Enjoy your coffee.'), el('p', 'Requests from your agents show up here by themselves.')), ...past]))
  }
  look(); setInterval(look, 3000); document.addEventListener('visibilitychange', look)
}
`

export const PAGE = (nonce: string, data: object): string => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>AirLock</title><meta name="theme-color" content="#000503"><link rel="manifest" href="/app.webmanifest" crossorigin="use-credentials"><link rel="icon" href="/icon.png"><link rel="apple-touch-icon" href="/icon.png"><meta name="apple-mobile-web-app-title" content="AirLock"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style nonce="${nonce}">${STYLE}</style>
<main><header>${MARK}<span>AirLock</span><span id="link"></span></header><p id="state" role="status"></p><div id="body"></div><div id="alerts"></div></main><div id="moment" role="status" hidden></div>
<script type="application/json" id="data">${JSON.stringify(data).replace(/</g, '\\u003c')}</script>
<script nonce="${nonce}">${SCRIPT}</script></html>`

function crc(b: Buffer): number {
  let c = ~0
  for (const x of b) {
    c ^= x
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0)
  }
  return ~c >>> 0
}
const chunk = (type: string, data: Buffer): Buffer => {
  const [size, sum, body] = [Buffer.alloc(4), Buffer.alloc(4), Buffer.concat([Buffer.from(type), data])]
  size.writeUInt32BE(data.length)
  sum.writeUInt32BE(crc(body))
  return Buffer.concat([size, body, sum])
}
/** The same mark as a PNG, for the Home Screen. It fills the square, because phones cut their own corners. */
export function icon(size = 512): Buffer {
  const at = (v: number): number => (v * size) / 120
  const half = size / 2
  const over = (from: readonly number[], to: readonly number[], share: number): number[] => from.map((v, i) => v + (to[i]! - v) * share)
  const cover = (distance: number): number => Math.min(1, Math.max(0, 0.5 - distance))
  const bar = (x: number, y: number, left: number): number => {
    const [dx, dy] = [x - at(left + 3), Math.max(0, Math.abs(y - half) - at(19))]
    return cover(Math.hypot(dx, dy) - at(3.5))
  }
  const rows = Buffer.alloc(size * (size * 3 + 1))
  for (let y = 0; y < size; y++)
    for (let x = 0; x < size; x++) {
      const [px, py] = [x + 0.5, y + 0.5]
      const r = Math.hypot(px - half, py - half)
      let c = over([0, 5, 3], [11, 21, 18], cover(r - at(38)))
      c = over(c, [251, 251, 246], cover(Math.abs(r - at(38)) - at(1.6)))
      c = over(c, [255, 138, 117], bar(px, py, 45))
      c = over(c, [33, 251, 172], bar(px, py, 69))
      c.forEach((v, i) => (rows[y * (size * 3 + 1) + 1 + x * 3 + i] = Math.round(v)))
    }
  const head = Buffer.alloc(13)
  head.writeUInt32BE(size, 0)
  head.writeUInt32BE(size, 4)
  head.set([8, 2, 0, 0, 0], 8)
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', head), chunk('IDAT', deflateSync(rows)), chunk('IEND', Buffer.alloc(0))])
}
