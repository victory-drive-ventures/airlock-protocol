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
button{width:100%;padding:.8rem 1.1rem;font-weight:600;color:var(--ink);background:var(--mint);cursor:pointer;touch-action:manipulation;-webkit-tap-highlight-color:transparent;transition:transform .12s,opacity .2s}
button:active{transform:scale(.97)}
button:disabled{opacity:.45}
button:focus-visible,input:focus-visible,pre:focus-visible{outline:3px solid #5a6fc4;outline-offset:3px}
.acts{display:grid;grid-template-columns:1fr 1.6fr;gap:.6rem;margin-top:1.1rem}
.acts>:only-child,.wide{grid-column:1/-1}
article button{background:var(--ink);color:var(--paper)}
article button.no,article button.wide{background:transparent;color:var(--ink);box-shadow:inset 0 0 0 1.5px #00050366}
article button.wide{font-size:15.5px;line-height:1.25}
.foot{display:flex;justify-content:center;gap:1.4rem}.foot button{width:auto}
.sweep{width:auto;min-height:44px;margin-top:.7rem;padding:.4rem 1.1rem;border-radius:999px;background:none;border:1.5px solid var(--soft);color:var(--soft);font-size:15px;font-weight:500}
article button.halt{color:var(--ink);min-height:44px;margin-top:.55rem;padding:.4rem .8rem;background:none;font-size:15px;font-weight:500;text-decoration:underline;text-underline-offset:3px}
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
.tabs{position:sticky;bottom:0;z-index:1;display:grid;grid-template-columns:repeat(4,1fr);gap:.2rem;margin:auto -1rem calc(-1*(env(safe-area-inset-bottom) + 1.5rem));padding:.5rem 1rem calc(env(safe-area-inset-bottom) + .5rem);background:var(--ink);border-top:1px solid var(--line)}
.tabs[hidden]{display:none}time{white-space:nowrap;flex:none}
.tabs button{min-height:52px;padding:.4rem .2rem;border-radius:14px;background:none;color:var(--soft);font-size:clamp(13px,3.6vw,15px);font-weight:500;white-space:nowrap}
.tabs button[aria-current]{background:var(--panel);color:var(--paper);box-shadow:inset 0 0 0 1px var(--line)}
.tabs i{display:inline-block;min-width:1.35em;margin-left:.4em;padding:0 .35em;border-radius:1em;background:var(--coral);color:var(--ink);font-style:normal;font-weight:600;font-size:13px}
.tabs i.calmly{background:#ffffff1f;color:var(--paper)}
#alerts{padding-bottom:1.5rem}
.agent{background:var(--panel);border-radius:22px;padding:1.1rem;margin:0 0 .9rem}
.agent h2{font-size:1.45rem;margin:.5rem 0 .1rem;overflow-wrap:anywhere}
.agent .where,.agent .from{color:var(--soft)}
.is{display:inline-flex;align-items:center;gap:.5rem;font-weight:600;color:var(--paper)}
.is::before{content:"";width:9px;height:9px;border-radius:50%;background:var(--soft);flex:none}
.is.working::before{background:var(--mint);animation:pulse 1.6s ease-in-out infinite}.is.finished::before{background:none;box-shadow:inset 0 0 0 2px var(--mint)}
.is.waiting::before,.is.stopped::before{background:var(--coral)}.is.asking::before{background:var(--haze)}.is.long::before{background:var(--butter)}
@keyframes pulse{50%{opacity:.25}}
.agent>.note,.agent>.lock{color:var(--soft)}
.lock{font-size:15px;margin-top:.7rem}.lock b{color:var(--butter);font-weight:600}
.steps{list-style:none;margin:.9rem 0 0;padding:0}
.steps li[hidden]{display:none}.steps li:nth-child(n+3){animation:fade .15s both}
.steps li{margin:0;padding:.65rem 0;border-top:1px solid var(--line)}
.steps div{display:flex;justify-content:space-between;gap:.8rem;font-size:14px;color:var(--soft)}
.steps b{font-weight:500;color:var(--paper)}.steps .refused b,.steps .failed b{color:var(--coral)}
.steps code{display:block;margin-top:.25rem;font:13.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere;color:var(--mint)}
.steps .refused code{color:#ffc9bd}
.steps p{font-size:14.5px;margin-top:.3rem;color:var(--soft)}
.agent button{min-height:46px;padding:.4rem;margin-top:.5rem;background:none;color:var(--paper);box-shadow:inset 0 0 0 1.5px var(--line);font-size:15.5px;font-weight:500}
.more::after{content:"";display:inline-block;width:.45em;height:.45em;margin-left:.6em;border:solid;border-width:0 1.5px 1.5px 0;transform:translateY(-.2em) rotate(45deg)}.more[aria-expanded=true]::after{transform:translateY(.08em) rotate(225deg)}
.agent .acts button{margin:0;min-height:56px}
.agent .acts button.sure{background:var(--coral);color:var(--ink);box-shadow:none;font-weight:600}
.agent .acts button.go{background:var(--mint);color:var(--ink);box-shadow:none;font-weight:600}
.part-of{margin:1.6rem 0 .7rem;font-size:1.05rem;font-weight:600}
.two{display:grid;grid-template-columns:1fr 1fr;gap:.6rem;margin-top:.5rem}.two>:only-child{grid-column:1/-1}
.sums{display:grid;grid-template-columns:repeat(3,1fr);margin:1.3rem 0 .4rem;padding:0}
.sums div{padding:0 .8rem;border-left:1px solid var(--line)}.sums div:first-child{padding-left:0;border:0}
.sums dt{font-size:14.5px;line-height:1.3;color:var(--soft)}.sums dd{margin:0 0 .15rem;font-size:2.6rem;line-height:1;font-weight:500;letter-spacing:-.04em;font-variant-numeric:tabular-nums}
.sums{grid-auto-flow:column}.sums div{display:flex;flex-direction:column-reverse;justify-content:flex-end}
.need{display:block;margin-top:1rem;background:var(--coral)}
.rows{list-style:none;margin:0;padding:0}.rows li{margin:0;padding:.7rem 0}.rows li+li{border-top:1px solid var(--line)}
.rows div{display:flex;justify-content:space-between;gap:.8rem}.rows b{color:var(--paper);font-weight:600;overflow-wrap:anywhere}
.asks{background:var(--panel);border-radius:22px;padding:1.1rem;margin:1.2rem 0 0;box-shadow:inset 0 0 0 1.5px var(--haze)}
.asks .from,.asks .where{color:var(--soft)}.asks h2{font-size:1.6rem;margin:.5rem 0 .1rem}
.asks .wrote{margin-top:.8rem;font-size:15px;color:var(--haze);font-weight:600}
.asks .doubt{margin-top:.6rem;padding:.7rem .85rem;border-radius:12px;background:#ffab9b1f;color:#ffc9bd;font-size:15px}
fieldset{margin:1rem 0 0;padding:0;border:0;min-width:0}legend{padding:0;font-size:1.1rem;line-height:1.4;font-weight:500;white-space:pre-wrap;overflow-wrap:anywhere}
.pick{display:flex;gap:.8rem;align-items:flex-start;margin-top:.55rem;padding:.8rem .9rem;border-radius:14px;box-shadow:inset 0 0 0 1.5px var(--line);cursor:pointer}
.pick:has(:checked){box-shadow:inset 0 0 0 2px var(--haze);background:#dfe9f714}
.pick input{width:22px;height:22px;min-height:0;margin:.1rem 0 0;padding:0;flex:none;box-shadow:none;accent-color:var(--haze)}
.pick span{min-width:0;overflow-wrap:anywhere;white-space:pre-wrap}.pick b{display:block;font-weight:600}.pick small{display:block;font-size:14.5px;color:var(--soft)}
.asks button{width:100%;margin-top:1rem;background:var(--haze);color:var(--ink)}.asks button:disabled{opacity:.45}
.asks .foot button{width:auto;min-height:44px;margin-top:.55rem;padding:.4rem 1rem;background:none;color:var(--soft);font-size:15px;font-weight:500;text-decoration:underline;text-underline-offset:3px}
.asks .note{color:var(--soft)}
.lead{color:var(--soft);margin-top:.5rem}
.seal{display:flex;gap:.8rem;align-items:center;background:var(--panel);border-radius:18px;padding:1rem;margin-top:1.1rem}.seal .mark{width:44px;height:44px;flex:none}.seal b{display:block;font-weight:600}.seal p{margin:0;color:var(--soft);font-size:15px}.seal.bad{box-shadow:inset 0 0 0 2px var(--coral)}
.which{display:grid;grid-template-columns:1fr 1fr;gap:.3rem;margin:1rem 0 .2rem;padding:.25rem;border-radius:16px;background:var(--panel)}
.which button{min-height:44px;padding:.3rem;border-radius:12px;background:none;color:var(--soft);font-size:15px;font-weight:500}.which button[aria-pressed=true]{background:#ffffff1a;color:var(--paper)}
.slips{list-style:none;margin:0;padding:0}.slips li{margin:0;border-top:1px solid var(--line)}.slips li:first-child{border:0}
.slips summary{display:grid;grid-template-columns:auto 1fr auto;gap:.1rem .7rem;align-items:baseline;min-height:48px;padding:.75rem 0;cursor:pointer;list-style:none}.slips summary::-webkit-details-marker{display:none}
.slips summary::before{content:"";width:9px;height:9px;border-radius:50%;background:var(--mint);align-self:center}.slips .stopped summary::before{background:var(--coral)}.slips .approved summary::before{background:none;box-shadow:inset 0 0 0 2px var(--mint)}
.slips b{font-weight:600;overflow-wrap:anywhere;min-width:0}.slips time,.slips small{color:var(--soft);font-size:14px}.slips small{grid-column:2/-1}
.slips dl{margin:0 0 .9rem;padding:.8rem .9rem;border-radius:14px;background:#ffffff0d;font-size:15px}.slips dt{color:var(--soft);font-size:13.5px}.slips dd{margin:0 0 .55rem;overflow-wrap:anywhere}.slips dd:last-child{margin:0}.slips code{font:13.5px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--mint)}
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
  let finishes = d.done
  const words = (h, t, ...more) => $('alerts').replaceChildren(box('section', 'panel', el('h3', h), ...(t ? [el('p', t)] : []), ...more))
  const button = (t, act, quiet) => { const b = el('button', t, { className: quiet ? 'quiet' : '' }); b.onclick = async () => { b.disabled = true; try { await act() } catch { words('Alerts', 'That did not work. Reload the page to try again.') } }; return b }
  const on = (t) => words('Alerts are on', t, button(finishes ? 'Alert me only when an agent needs me' : 'Also when an agent finishes', async () => {
    const a = await post('/push', { finished: !finishes })
    if (a.done) finishes = !finishes
    on(a.say)
  }, true), button('Turn alerts off', async () => {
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
  let busy = false, acting = false, last = '', known = '', tab = ['away', 'live', 'receipts', 'sites'].find((t) => location.hash === '#' + t) || 'asks'
  // What the computer said last, so that another tab shows at once.
  let seen, slips, places, stoppedOnly = false
  const openSlips = new Set()
  const opened = new Set()
  /** The doors say what happened, before the words do. */
  const moment = async (yes, plain, slanted) => {
    $('moment').className = yes ? 'yes' : 'no'
    $('moment').replaceChildren(mark(), title('h1', plain, slanted))
    $('moment').hidden = false
    buzz(yes ? 30 : [25, 60, 25])
    await wait(1250)
    $('moment').hidden = true
  }
  const DONE = { '/allow': [true, 'Allowed.', 'Off it goes.'], '/deny': [false, 'Denied.', 'Not today.'], '/stop': [false, 'Stopped.', 'It waits for you.'], '/halt': [false, 'Stopped.', 'It waits for you.'], '/answer': [true, 'Answered.', 'Back to work.'], '/trust': [true, 'Trusted.', 'Fewer stops from here.'] }
  const act = async (c, path, buttons, more) => {
    busy = acting = true; buttons.forEach((b) => { b.disabled = true }); say('')
    let a
    try {
      if (path === '/allow') {
        const ch = await post('/ask', { id: c.id, mac: c.mac, ...more })
        a = ch.challenge ? await post('/allow', { id: c.id, signed: await sign(ch) }) : ch
      } else if (path === '/answer') {
        const ch = await post('/pick', { id: c.id, ...more })
        a = ch.challenge ? await post('/answer', { id: c.id, signed: await sign(ch) }) : ch
      } else if (path === '/trust') {
        const ch = await post('/trust', { id: c.id })
        a = ch.challenge ? await post('/trusted', { id: c.id, signed: await sign(ch) }) : ch
      } else a = await post(path, more || { id: c.id, mac: c.mac })
      if (/trust|never/.test(path)) places = undefined
      if (a.done && DONE[path]) await moment(...DONE[path])
      else say(a.say)
    } catch { say('That did not work, or you cancelled it. Nothing changed.') }
    busy = acting = false; last = ''; await look()
    if (!a || !a.done) scrollTo(0, 0)
  }
  const ago = (at) => { const m = Math.floor((Date.now() - at) / 60000); return m < 1 ? 'just now' : m < 60 ? m + ' min ago' : Math.floor(m / 60) + ' h ago' }
  // What the person cleared is gone from the page at once. If the computer still lists it some seconds later, it comes back.
  const gone = new Map(), nameOf = (c) => c.id + ' ' + c.at
  const left = (cs) => cs.filter((c) => !(Date.now() - gone.get(nameOf(c)) < 15000))
  const clean = async (calls, asks) => {
    const all = [...calls, ...asks]
    all.forEach((c) => gone.set(nameOf(c), Date.now()))
    buzz(15); say('')
    // Another card may ask "are you sure?". It is drawn again too, but never while an answer is on its way.
    if (!acting) { busy = false; again() }
    let a
    try { a = await post('/clear', { calls: calls.map((c) => ({ id: c.id, mac: c.mac })), ...(asks.length && { asks: asks.map((q) => q.id) }) }) } catch {}
    if (!a || !a.done) { all.forEach((c) => gone.delete(nameOf(c))); if (!acting) again(); scrollTo(0, 0); return say(a ? a.say : 'Your computer did not answer, so nothing was cleared.') }
    look()
  }
  const card = (c) => {
    const b = box('article', c.kind, box('div', 'from', el('span', c.app || 'Your agent'), el('time', ago(c.at), { at: c.at })), el('h2', c.what))
    if (c.folder) b.append(el('p', 'in ' + c.folder, { className: 'where' }))
    for (const p of c.parts) b.append(box('div', 'part ' + p.kind, ...(p.kind === 'run' ? [] : [el('b', p.name)]), el('pre', p.text, { tabIndex: 0 })))
    b.append(...c.why.map((w) => el('p', w, { className: 'why' })))
    const yes = el('button', 'Allow once'), no = el('button', 'Deny', { className: 'no' }), halt = el('button', 'Stop this agent', { className: 'halt' }), clear = el('button', 'Clear', { className: 'halt' })
    clear.setAttribute('aria-label', 'Clear this request without allowing it')
    const more = c.can && c.trust ? el('button', 'Allow and trust ' + c.trust.join(', '), { className: 'wide' }) : undefined
    const all = [yes, no, halt, clear, ...(more ? [more] : [])]
    yes.onclick = () => act(c, '/allow', all); no.onclick = () => act(c, '/deny', all)
    if (more) more.onclick = () => act(c, '/allow', all, { trust: c.trust })
    const free = c.can && c.unlock ? el('button', 'Unlock for ' + c.unlock.minutes + ' minutes', { className: 'wide' }) : undefined
    if (free) {
      all.push(free)
      free.onclick = () => {
        busy = true
        const u = c.unlock, sure = el('button', 'Unlock for ' + u.minutes + ' minutes'), back = el('button', 'Go back', { className: 'no' })
        sure.onclick = () => act(c, '/allow', [sure, back], { unlock: u.seal }); back.onclick = () => { busy = false; again() }
        const list = (name, xs) => xs.length ? [box('div', 'part', el('b', name), el('pre', xs.slice(0, 12).join('\n') + (xs.length > 12 ? '\nand ' + (xs.length - 12) + ' more' : ''), { tabIndex: 0 }))] : []
        b.replaceChildren(title('h2', 'Unlock', 'this session?'), ...list('It read', u.read), ...list('It also read something AirLock cannot name, with', u.by),
          el('p', 'For ' + u.minutes + ' minutes it can run commands, change files and send data without asking. If any of this text was hostile, it can steer your agent in that time.', { className: 'why' }),
          el('p', 'It locks again when it reads something new, except from the places named here. Commands that can destroy work still ask.', { className: 'note' }), box('div', 'acts', back, sure))
        scrollTo(0, 0)
      }
    }
    clear.onclick = () => clean([c], [])
    halt.onclick = () => {
      // A slip here would cost the person the rest of the session.
      busy = true
      const sure = el('button', 'Yes, stop it'), back = el('button', 'Go back', { className: 'no' })
      sure.onclick = () => act(c, '/stop', [sure, back]); back.onclick = () => { busy = false; again() }
      b.replaceChildren(title('h2', 'Stop', 'this agent?'), el('p', 'It can do nothing more until you unlock it at your computer. A command that already runs is not cut off.', { className: 'why' }), box('div', 'acts', back, sure))
    }
    b.append(box('div', 'acts', no, ...(c.can ? [yes] : []), ...(more ? [more] : []), ...(free ? [free] : [])))
    if (more) b.append(el('p', 'With trust, it stops asking because of that, in this session, for up to ' + c.hours + ' hours. Text from there can then steer your agent, so trust only a place you know.', { className: 'note' }))
    b.append(box('div', 'foot', clear, halt))
    return b
  }
  // What the person has picked so far. The page is drawn again while they read.
  const picks = new Map()
  /** A question is no request: it has another look, other words, and nothing to allow. */
  const question = (q) => {
    const b = box('section', 'asks', box('div', 'from', el('span', q.app || 'Your agent'), el('time', ago(q.at), { at: q.at })), el('h2', 'Your agent has a question'), el('p', 'in ' + (q.folder || q.project), { className: 'where' }))
    b.setAttribute('aria-label', 'Question from ' + (q.app || 'your agent') + ' in ' + q.project)
    if (q.outside) b.append(el('p', 'This session has read outside content, which may have shaped this question. Be careful with it.', { className: 'doubt' }))
    const clear = el('button', 'Clear', { className: 'halt' })
    clear.setAttribute('aria-label', 'Clear this question from your phone. It still waits at your computer.')
    clear.onclick = () => clean([], [q])
    if (!q.asked) { b.append(el('p', 'Your phone cannot answer this one. It waits at your computer.', { className: 'note' }), box('div', 'foot', clear)); return b }
    const mine = picks.get(q.id) || q.asked.map(() => -1), send = el('button', 'Send answer', { disabled: mine.includes(-1) })
    picks.set(q.id, mine)
    b.append(el('p', 'Your agent wrote this:', { className: 'wrote' }))
    q.asked.forEach((x, i) => {
      const f = box('fieldset', '', el('legend', x.question))
      x.options.forEach((o, j) => {
        const r = el('input', '', { type: 'radio', name: q.id + i, checked: mine[i] === j })
        r.onchange = () => { mine[i] = j; send.disabled = mine.includes(-1) }
        f.append(box('label', 'pick', r, box('span', '', el('b', o.label), ...(o.about ? [el('small', o.about)] : []))))
      })
      b.append(f)
    })
    send.onclick = () => act({ id: q.id }, '/answer', [send], { picks: mine })
    b.append(send, el('p', 'This only answers the question. A risky command still asks you by itself.', { className: 'note' }), box('div', 'foot', clear))
    return b
  }
  const APPS = { 'claude-code': 'Claude Code', codex: 'Codex', 'copilot-cli': 'Copilot', copilot: 'Copilot', antigravity: 'Antigravity', devin: 'Devin', 'grok-build': 'Grok Build' }
  const app = (a) => APPS[a.app] || 'Your agent'
  const time = (at) => el('time', ago(at), { at })
  const clock = (at) => new Date(at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
  const many = (n, one) => n + ' ' + one + (n === 1 ? '' : 's')
  const HOW = { running: 'Now', ran: '', failed: 'Failed', refused: 'Stopped by AirLock', allowed: '' }
  const IS = { working: 'Working', long: 'On one long step', waiting: 'Needs you', asking: 'Has a question', finished: 'Finished', stopped: 'You stopped it', quiet: 'Quiet' }
  const lasted = (ms) => { const m = Math.floor(ms / 60000); return m < 1 ? '' : m < 60 ? m + ' min' : Math.floor(m / 60) + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '') }
  // How long it has been at it. The first minute says nothing.
  const says = (a) => { const t = a.since && (a.state === 'working' ? lasted(Date.now() - a.since) : a.state === 'finished' ? lasted(a.ended - a.since) : ''); return IS[a.state] + (t ? (a.state === 'working' ? ' for ' : ' after ') + t : '') }
  const is = (a) => el('span', says(a), { className: 'is ' + a.state, of: a })
  const step = (s) => box('li', s.how, box('div', '', el('b', s.project ? s.what + ' in ' + s.project : HOW[s.how] ? HOW[s.how] + ': ' + s.what : s.what), time(s.at)), ...(s.text ? [el('code', s.text)] : []), ...(s.why ? [el('p', s.why)] : []))
  const go = (to) => {
    if (acting) return
    busy = false; tab = to; last = ''; history.replaceState(null, '', to === 'asks' ? '/' : '/#' + to); say(''); if (seen) draw(...seen); look(); scrollTo(0, 0)
  }
  const agent = (a) => {
    const b = box('section', 'agent', box('div', 'from', is(a), time(a.at)), el('h2', a.project), el('p', app(a) + ', ' + many(a.ran, 'step') + (a.refused ? ', ' + a.refused + ' stopped' : ''), { className: 'where' }))
    b.setAttribute('aria-label', app(a) + ' in ' + a.project)
    if (a.state === 'long') b.append(el('p', 'It may be a long command, or something that waits at your computer.', { className: 'note' }))
    if (a.locked) { const l = el('p', '', { className: 'lock' }); l.append(el('b', 'Locked. '), 'It read ' + a.locked.slice(0, 3).join(', ') + (a.locked.length > 3 ? ' and ' + (a.locked.length - 3) + ' more' : '') + ', so commands and edits ask you first.'); b.append(l) }
    const steps = a.steps.slice(0, 8).map(step), rest = steps.slice(2)
    b.append(box('ul', 'steps', ...steps))
    const acts = box('div', 'two')
    if (rest.length) {
      // The steps are here already, so this waits for nothing.
      const more = el('button', '', { className: 'more' })
      const show = (all) => { rest.forEach((s) => { s.hidden = !all }); more.textContent = all ? 'Show less' : 'Show ' + rest.length + ' more'; more.setAttribute('aria-expanded', all) }
      more.onclick = () => { const all = !opened.has(a.id); all ? opened.add(a.id) : opened.delete(a.id); show(all) }
      show(opened.has(a.id)); acts.append(more)
    }
    if (a.state === 'waiting' || a.state === 'asking') { const see = el('button', a.state === 'asking' ? 'See its question' : 'See what it needs'); see.onclick = () => go('asks'); acts.append(see) }
    if (a.state !== 'waiting' && a.state !== 'stopped') {
      const halt = el('button', 'Stop this agent')
      halt.onclick = () => {
        busy = true
        const sure = el('button', 'Yes, stop it', { className: 'sure' }), back = el('button', 'Go back')
        sure.onclick = () => act({ id: a.id }, '/halt', [sure, back]); back.onclick = () => { busy = false; again() }
        b.replaceChildren(title('h2', 'Stop', 'this agent?'), el('p', app(a) + ' in ' + a.project, { className: 'where' }), el('p', 'It can do nothing more until you unlock it at your computer. A command that already runs is not cut off.', { className: 'why' }), box('div', 'acts', back, sure))
        b.scrollIntoView({ block: 'center' })
      }
      acts.append(halt)
    }
    if (acts.childNodes.length) b.append(acts)
    if (a.state === 'stopped') b.append(el('p', 'Only you can start it again, at your computer.', { className: 'note' }))
    return b
  }
  const calm = (h, em, t) => box('div', 'calm rest', mark(), title('h1', h, em), el('p', t))
  const live = (l) => l.agents.length
    ? [box('div', 'count', title('h1', l.agents.length === 1 ? 'One agent' : l.agents.length + ' agents', 'on your computer.'), el('p', 'Only your computer and this phone see this.', { className: 'lead' })), ...l.agents.map(agent)]
    : [calm('No agents', 'yet.', 'Each one shows up here at its next step.')]
  const away = (l, n) => {
    const sum = (v, t) => box('div', '', el('dt', t), el('dd', String(v)))
    const need = el('button', n === 1 ? 'One thing needs you' : n + ' things need you', { className: 'need' }); need.onclick = () => go('asks')
    const row = (a) => box('li', '', box('div', '', el('b', a.project), is(a)), el('p', app(a) + ', ' + many(a.ran, 'step') + (a.failed ? ', ' + a.failed + ' failed' : '') + (a.refused ? ', ' + a.refused + ' stopped' : '')))
    const list = (h, name, xs) => xs.length ? [box('section', 'panel', el('h3', h), box('ul', name, ...xs))] : []
    return [box('div', 'count', title('h1', 'While you', 'were away.'), el('p', 'Since ' + clock(l.since) + ', when you started this.', { className: 'lead' })),
      box('dl', 'sums', sum(l.ran, l.ran === 1 ? 'step ran' : 'steps ran'), sum(l.stopped, 'stopped by AirLock'), sum(l.answered, l.answered === 1 ? 'answer from you' : 'answers from you')),
      ...(n ? [need] : l.agents.length ? [el('p', 'Nothing needs you now.', { className: 'lead' })] : []),
      ...(l.slept || []).map((s) => el('p', 'Your computer was asleep from ' + clock(s.from) + ' to ' + clock(s.to) + '. Your agents stood still then. Keep it plugged in, with the lid open.', { className: 'lead' })),
      ...list('Your agents', 'rows', l.agents.map(row)),
      ...list('What AirLock stopped', 'steps', l.refused.map((r) => step({ ...r, how: 'refused' }))),
      ...(l.answers.length ? [answers('What you answered', l.answers)] : []),
      ...(l.agents.length || l.answers.length ? [] : [el('p', 'Nothing has happened yet.', { className: 'lead' })])]
  }
  const answers = (h, xs) => box('section', 'panel past', el('h3', h), box('ul', '', ...xs.map((p) => box('li', p.yes ? 'yes' : 'no', el('b', p.say), el('span', p.what), time(p.at)))))
  const SLIP = { allowed: 'Allowed', stopped: 'Stopped', approved: 'You approved it' }
  const slip = (r) => {
    const facts = [['Decision', SLIP[r.how]], ['Why', r.why], ['Tool', r.tool], ['When', new Date(r.at).toLocaleString()], ...(r.outside ? [['Outside content', 'This session had read some.']] : []), ['Signed', r.signed ? 'Yes, by the key on your computer.' : 'Not yet. That happens when the agent ends its turn.']]
    const list = el('dl', ''); for (const [k, v] of facts) list.append(el('dt', k), el('dd', v))
    const code = el('dd', ''); code.append(el('code', r.hash)); list.append(el('dt', 'Receipt ' + r.n), code)
    const more = box('details', '', box('summary', '', el('b', r.what), time(r.at), el('small', SLIP[r.how] + ', ' + (APPS[r.app] || 'your agent'))), list)
    more.open = openSlips.has(r.n); more.ontoggle = () => { more.open ? openSlips.add(r.n) : openSlips.delete(r.n) }
    return box('li', r.how, more)
  }
  const paper = (r) => {
    if (!r) return [calm('Checking', 'your receipts.', 'Your computer goes through all of them.')]
    if (!r.count) return [calm('No receipts', 'yet.', 'They show up here when an agent ends its turn.')]
    const pick = (words, only) => { const b = el('button', words); b.setAttribute('aria-pressed', stoppedOnly === only); b.onclick = () => { stoppedOnly = only; last = ''; draw(...seen) }; return b }
    const xs = stoppedOnly ? r.stopped : r.all
    return [box('div', 'count', title('h1', 'Every decision,', 'signed.'), el('p', 'Receipts never hold a command or its output.', { className: 'lead' })),
      box('div', r.ok ? 'seal' : 'seal bad', mark(), box('div', '', el('b', r.ok ? 'All ' + r.count.toLocaleString() + ' receipts check out' : 'Something is wrong with your receipts'), el('p', r.ok ? 'Nothing was changed or removed. ' + (r.signed === r.count ? 'All are signed.' : r.signed.toLocaleString() + ' are signed.') : r.problem + '. Look into this at your computer.'))),
      box('div', 'which', pick('Newest', false), pick('Stopped', true)),
      xs.length ? box('ul', 'slips', ...xs.map(slip)) : el('p', 'AirLock has stopped nothing.', { className: 'lead' })]
  }
  const day = (at) => new Date(at).toLocaleDateString([], { month: 'short', day: 'numeric' })
  const some = (xs) => xs.length < 3 ? xs.join(' and ') : xs.slice(0, 2).join(', ') + ' and ' + (xs.length - 2) + ' more'
  /** Leads from the pages a person looks at most to the sites. No tab of its own: it is needed once in a while. */
  const door = () => {
    if (!places || !(places.could.length + places.trusted.length)) return []
    const n = places.could.length, b = el('button', n ? (n === 1 ? 'See the site' : 'See the ' + n + ' sites') : 'See them'); b.onclick = () => go('sites')
    return [box('section', 'panel', el('h3', n ? 'Fewer stops' : 'Sites you trust'), el('p', n ? (n === 1 ? 'One site keeps' : n + ' sites keep') + ' stopping your agents. You could trust ' + (n === 1 ? 'it.' : 'them.') : 'Your agents read ' + (places.trusted.length === 1 ? 'one place' : places.trusted.length + ' places') + ' without a stop.'), b)]
  }
  const sites = (p) => {
    const back = el('button', 'Go back', { className: 'sweep' }); back.onclick = () => go('asks')
    if (!p) return [calm('Looking', 'at your sites.', '')]
    const could = (s) => {
      const b = box('section', 'agent', el('h2', s.name), el('p', 'in ' + s.project, { className: 'where' }), el('p', s.why, { className: 'why' }))
      b.setAttribute('aria-label', s.name + ' in ' + s.project)
      const yes = el('button', s.again ? 'Trust ' + p.days + ' more days' : 'Trust for ' + p.days + ' days', { className: 'go' }), no = el('button', "Don't suggest")
      yes.onclick = () => {
        busy = true
        const sure = el('button', 'Trust it', { className: 'go' }), stop = el('button', 'Go back')
        sure.onclick = () => act({ id: s.id }, '/trust', [sure, stop]); stop.onclick = () => { busy = false; again() }
        b.replaceChildren(title('h2', 'Can a stranger', 'write there?'), el('p', s.name, { className: 'where' }), el('p', 'If so, also in comments, reviews or a forum, go back. Text from there could then steer your agent, and AirLock would not stop it.', { className: 'why' }),
          el('p', 'This covers ' + s.project + ' and your own repositories inside it, for ' + p.days + ' days. Commands that can destroy work still ask you.', { className: 'note' }), box('div', 'acts', stop, sure))
        b.scrollIntoView({ block: 'center' })
      }
      no.onclick = () => act({ id: s.id }, '/never', [yes, no], { id: s.id })
      b.append(box('div', 'acts', no, yes))
      return b
    }
    const held = (s) => {
      const b = box('section', 'agent', el('h2', s.name), el('p', 'in ' + some(s.projects) + ', until ' + day(s.until), { className: 'where' })), end = el('button', 'Stop trusting')
      b.setAttribute('aria-label', 'You trust ' + s.name)
      end.onclick = () => act({ id: s.id }, '/untrust', [end], { id: s.id })
      b.append(end)
      return b
    }
    return [box('div', 'count', title('h1', 'Sites', 'you trust.'), el('p', 'After reading these, your agents go on without a stop. AirLock never trusts one by itself.', { className: 'lead' }), back),
      ...(p.could.length ? [el('h3', 'You could trust', { className: 'part-of' }), ...p.could.map(could)] : []),
      ...(p.trusted.length ? [el('h3', 'You trust now', { className: 'part-of' }), ...p.trusted.map(held)] : []),
      ...(p.could.length + p.trusted.length ? [] : [el('p', 'Nothing yet. When a site stops the same project three times, it shows up here.', { className: 'lead' })])]
  }
  const tabs = (n, active) => {
    const t = (name, words, count, quiet) => { const b = el('button', words); if (count) b.append(el('i', String(count), { className: quiet ? 'calmly' : '' })); if (tab === name) b.setAttribute('aria-current', 'page'); b.onclick = () => go(name); return b }
    $('tabs').hidden = false
    $('tabs').replaceChildren(t('asks', 'Needs you', n), t('live', 'Live', active, true), t('away', 'Away'), t('receipts', 'Receipts'))
  }
  /** Shows what the phone knows already, at once. The next look brings what is new. */
  const again = () => { last = ''; seen ? draw(...seen) : look() }
  // A page that is drawn again under a finger loses the tap. The click comes a moment after the finger is gone.
  let touched = 0, asking = 0, asked = 0, shown = 0
  document.addEventListener('pointerdown', () => { touched = Date.now() + 5000 })
  for (const up of ['pointerup', 'pointercancel']) document.addEventListener(up, () => { touched = Date.now() + 350 })
  // An iPhone shows a pressed button only when someone listens for this.
  document.addEventListener('touchstart', () => {}, { passive: true })
  const look = async () => {
    asking++
    try { await fresh(++asked) } finally { asking-- }
  }
  const fresh = async (turn) => {
    if (busy || document.hidden) return
    const soon = { signal: AbortSignal.timeout(10000) }
    let a, l, p = slips
    try {
      const [r, v, q, w] = await Promise.all([fetch('/calls', soon), fetch('/live', soon), tab === 'receipts' && fetch('/receipts'), (tab === 'sites' || !places || turn % 20 === 0) && fetch('/sites', soon).then((x) => x.json()).catch(() => {})])
      // The phone was removed, or this computer now shows another page.
      if (r.status === 404) return location.reload()
      ;[a, l] = [await r.json(), await v.json()]
      if (q) p = await q.json()
      if (w && w.could) places = w
    } catch { online(false); say('Your computer does not answer. Is Tailscale on, on this phone? If so, the computer is asleep or offline, or AirLock was stopped there. At the computer, this names the reason: airlock-mcp phone check'); last = ''; return }
    // An answer that was overtaken by a newer one is old.
    if (busy || !a.calls || !l.agents || turn < shown) return
    shown = turn
    if ($('link').className) { online(true); say('') }
    for (const t of document.querySelectorAll('time')) t.textContent = ago(t.at)
    for (const s of document.querySelectorAll('.is')) if (s.of) s.textContent = says(s.of)
    slips = p; seen = [a, l]
    if (Date.now() < touched) return void setTimeout(() => { if (!busy && shown === turn && Date.now() >= touched) draw(a, l) }, 400)
    draw(a, l)
  }
  const sweep = (calls, asks) => { const b = el('button', 'Clear all ' + (calls.length + asks.length), { className: 'sweep' }); b.setAttribute('aria-label', b.textContent + ' without allowing any'); b.onclick = () => clean(calls, asks); return b }
  const draw = (a, l) => {
    a = { ...a, calls: left(a.calls), asks: left(a.asks || []) }
    const now = JSON.stringify([tab, a, l, tab === 'receipts' && slips, places])
    if (now === last) return
    const asks = a.asks || [], all = [...a.calls, ...asks]
    const ids = all.map((c) => c.id).join()
    for (const id of picks.keys()) if (!ids.includes(id)) picks.delete(id)
    if (last && all.some((c) => !known.includes(c.id))) buzz(40)
    last = now; known = ids
    const n = all.length, active = l.agents.filter((x) => x.state === 'working' || x.state === 'long' || x.state === 'waiting' || x.state === 'asking').length
    document.title = n ? '(' + n + ') AirLock' : 'AirLock'
    tabs(n, active)
    $('alerts').hidden = n > 0 || tab !== 'asks'
    if (tab === 'sites') return $('body').replaceChildren(...sites(places))
    if (tab === 'live') return $('body').replaceChildren(...live(l))
    if (tab === 'receipts') return $('body').replaceChildren(...paper(slips))
    if (tab === 'away') return $('body').replaceChildren(...away(l, n), ...door())
    const past = a.past.length ? [answers('Past', a.past)] : []
    $('body').replaceChildren(...(n ? [box('div', 'count', title('h1', n === 1 ? 'One thing' : n + ' things', n === 1 ? 'needs you.' : 'need you.'), ...(n > 1 ? [sweep(a.calls, asks)] : [])), ...a.calls.map(card), ...asks.map(question)] : [calm('Nothing needs you.', 'Enjoy your coffee.', active ? (active === 1 ? 'One agent is' : active + ' agents are') + ' at work. Requests show up here by themselves.' : 'Requests from your agents show up here by themselves.'), ...door(), ...past]))
  }
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (e) => go(e.data === '/#away' ? 'away' : 'asks'))
    // An older phone page left an older worker, which knows one kind of alert only.
    navigator.serviceWorker.getRegistration().then((r) => r && r.update()).catch(() => {})
  }
  look(); setInterval(() => asking || look(), 3000); document.addEventListener('visibilitychange', look)
}
`

export const PAGE = (nonce: string, data: object): string => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>AirLock</title><meta name="theme-color" content="#000503"><link rel="manifest" href="/app.webmanifest" crossorigin="use-credentials"><link rel="icon" href="/icon.png"><link rel="apple-touch-icon" href="/icon.png"><meta name="apple-mobile-web-app-title" content="AirLock"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style nonce="${nonce}">${STYLE}</style>
<main><header>${MARK}<span>AirLock</span><span id="link"></span></header><p id="state" role="status"></p><div id="body"></div><div id="alerts"></div><nav id="tabs" class="tabs" aria-label="AirLock" hidden></nav></main><div id="moment" role="status" hidden></div>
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
