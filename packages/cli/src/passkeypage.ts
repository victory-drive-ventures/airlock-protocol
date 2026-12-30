// SPDX-License-Identifier: Apache-2.0
// The page on this computer where a person makes a passkey or confirms something with one. It answers, in this order: what is this, who
// asked for it, what exactly happens, and what the browser asks next. Like the phone's page, it has no outside parts, and everything goes
// in as text, never as HTML.
import { MARK, STYLE } from './phonepage'

export interface Pick {
  name: string
  note: string
  on: boolean
  /** All of what one box stands for, when its name does not say it. */
  list?: readonly string[]
}
/** Boxes to tick, before the person signs. */
export interface Picks {
  groups: readonly { title: string; items: readonly Pick[] }[]
  /** The label of a field for names that are not in a box. */
  field: string
  means: string
}
export interface PasskeyPage {
  title: string
  lead: string
  /** All of what the person agrees to. When there are `facts`, the page shows those and `means` in its place, which say the same. */
  text: string
  facts?: readonly (readonly [string, string])[]
  means?: string
  /** The command that opened the page, and its folder. */
  from: { command: string; folder: string }
  button: string
  /** What the passkeys that can sign are called where they are kept. */
  names: readonly string[]
  sign?: object
  make?: object
  pick?: Picks
}

const MORE = String.raw`
main{max-width:40rem}
#body{margin-top:2.2rem}
.step{color:var(--mint);font-size:15px;font-weight:600;margin-bottom:.5rem}
.lead{color:var(--soft);margin-top:.7rem}
article{margin:1.4rem 0 0}
dl{margin:0;display:grid;gap:.8rem}
dt{font-size:13.5px;font-weight:600}
dd{margin:.1rem 0 0;overflow-wrap:anywhere;white-space:pre-wrap}
article pre{max-height:45vh;overflow:auto}
article .means{white-space:pre-wrap;margin-top:1rem;padding-top:.9rem;border-top:1px solid #00050333}
fieldset{border:0;padding:0;margin:0 0 1.5rem;min-width:0}legend{font-weight:600;padding:0;margin-bottom:.4rem}
.pick{display:grid;grid-template-columns:auto minmax(0,1fr);gap:0 .8rem;padding:.6rem 0;border-top:1px solid #00050322;cursor:pointer}
.sum ul{margin:.3rem 0 1rem;padding-left:1.2rem;overflow-wrap:anywhere}.sum ul:last-child{margin-bottom:0}fieldset{color-scheme:light}.pick input{grid-row:1/3;align-self:start;width:1.35rem;height:1.35rem;min-height:0;margin:.1rem 0 0;padding:0;accent-color:#000503}
.pick b{font-weight:600}.pick b,.pick span{grid-column:2;overflow-wrap:anywhere}.pick span{font-size:14px}
details{margin:0 0 .6rem 2.15rem;font-size:14px}summary{cursor:pointer}details p{overflow-wrap:anywhere;margin:.4rem 0 0}
.field{display:block;font-size:14px}.field input{display:block;box-sizing:border-box;width:100%;margin-top:.4rem;padding:.7rem .8rem;font:inherit;font-size:16px;text-align:left;letter-spacing:normal;color:#000503;background:#fff;border:1.5px solid #000503;border-radius:12px}
.from pre{margin-top:.6rem}.panel.from{display:block;font-size:inherit;font-weight:inherit}
.from .where{color:var(--soft);margin-top:.5rem}
.next{color:var(--soft);margin:1.3rem 0 0}.next b{color:var(--paper);font-weight:600}
.acts{grid-template-columns:1fr 2fr}
.acts .no{background:transparent;color:var(--paper);box-shadow:inset 0 0 0 1.5px var(--line)}
#state{margin-top:1rem}
#left{margin-left:auto;color:var(--soft);font-size:14px;font-variant-numeric:tabular-nums}
.calm{padding:4rem 0}.calm .mark{width:180px}
.yes .outer{animation:left .6s .1s cubic-bezier(.3,1.5,.5,1) forwards}.yes .inner{animation:right .6s .1s cubic-bezier(.3,1.5,.5,1) forwards}
.no .outer{animation:right2 .4s .1s forwards}.no .inner{animation:left2 .4s .1s forwards}
@media (prefers-reduced-motion:reduce){.yes .outer{transform:translateX(-20px)}.yes .inner{transform:translateX(20px)}}
`

const SCRIPT = String.raw`
const d = JSON.parse(document.getElementById('data').textContent), $ = (id) => document.getElementById(id)
const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
const text = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const el = (tag, words, more) => Object.assign(document.createElement(tag), { textContent: words }, more)
const box = (tag, name, ...inside) => { const b = el(tag, '', { className: name }); b.append(...inside); return b }
let over = false
const finish = (ok, title, say) => {
  over = true
  document.title = title + ' AirLock'
  const h = el('h1', title, { tabIndex: -1 })
  $('body').replaceChildren(box('div', 'calm ' + (ok ? 'yes' : 'no'), document.querySelector('header .mark').cloneNode(true), h, el('p', say)))
  $('left').remove(); h.focus()
}
const send = async (body) => {
  let a
  try { a = await (await fetch(location.pathname, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).json() }
  catch { finish(false, 'Your terminal does not answer.', 'It may have stopped waiting. Look there to see what happened, and run the command again if you need to.'); return {} }
  if (a.done) finish(a.ok, a.title, a.say)
  else $('state').textContent = a.say
  return a
}
const saved = (n) => '“' + n + '”'
const next = () => {
  const p = el('p', '', { className: 'next' })
  if (d.make && !d.sign) p.append(el('b', 'Next, your browser asks where to keep it: '), 'this device, your password manager, or a security key. It is saved as ' + saved(d.make.name) + '. Only you can use it, and AirLock never gets the secret part.')
  else p.append(el('b', 'Next, your browser asks for your passkey: '), 'with your PIN, face, finger or security key. ' + (d.names.length === 1 ? 'Use ' + saved(d.names[0]) + '.' : 'Any of these works: ' + d.names.map(saved).join(', ') + '.'))
  return p
}
const yes = el('button', d.button, { id: 'yes' }), no = el('button', 'Cancel', { id: 'no', className: 'no' })
const boxes = []
const field = el('input', '', { type: 'text', autocomplete: 'off', spellcheck: false, autocapitalize: 'none' })
const choices = () => [
  ...d.pick.groups.map((g, n) => {
    const set = el('fieldset', '')
    set.append(el('legend', g.title))
    boxes[n] = g.items.map((i) => {
      const tick = el('input', '', { type: 'checkbox', checked: i.on })
      set.append(box('label', 'pick', tick, el('b', i.name), ...(i.note ? [el('span', i.note)] : [])))
      if (i.list) { const more = el('details', ''); more.append(el('summary', 'See all ' + i.list.length), el('p', i.list.join(', '))); set.append(more) }
      return tick
    })
    if (n === 0) { const l = box('label', 'field', d.pick.field); l.append(field); set.append(l) }
    return set
  }), el('p', d.pick.means, { className: 'means' })]
// Said again right above the button, so that a box or an empty field cannot be missed.
const sum = el('section', '', { className: 'panel sum' })
const told = () => {
  const [sites, places] = d.pick.groups.map((g, n) => g.items.filter((_, i) => boxes[n][i].checked).map((i) => i.name))
  const typed = field.value.split(/[ ,;]+/).filter(Boolean)
  const list = (all, none) => all.length ? box('ul', '', ...all.map((t) => el('li', t))) : el('p', none)
  sum.replaceChildren(el('h3', 'You are about to trust'), list([...sites, ...typed], 'Nothing yet.'), el('h3', 'In'), list(places, 'No project yet.'))
}
const draw = (step, title, lead) => {
  document.title = title + ' AirLock'
  const what = d.pick ? choices() : d.facts ? [box('dl', '', ...d.facts.map(([k, v]) => box('div', '', el('dt', k), el('dd', v)))), ...(d.means ? [el('p', d.means, { className: 'means' })] : [])] : [el('pre', d.text, { id: 'text', tabIndex: 0 })]
  $('body').replaceChildren(
    ...(step ? [el('p', step, { className: 'step' })] : []), el('h1', title), el('p', lead, { className: 'lead' }), box('article', '', ...what),
    box('section', 'panel from', el('h3', 'Did you just run this in your terminal?'), el('pre', d.from.command, { tabIndex: 0 }), el('p', 'in ' + d.from.folder, { className: 'where' }), el('p', 'If not, press Cancel. Then nothing changes.', { className: 'where' })),
    ...(d.pick ? [sum] : []), next(), box('div', 'acts', no, yes), el('p', '', { id: 'state' }))
  $('state').setAttribute('role', 'status')
}
draw(d.sign && d.adds ? 'Step 1 of 2' : '', d.title, d.lead)
if (d.pick) { told(); for (const e of ['input', 'change']) $('body').addEventListener(e, () => { told(); $('state').textContent = '' }) }
no.onclick = () => send({ cancel: true })
yes.onclick = async () => {
  yes.disabled = true
  if (d.pick) {
    delete d.sign
    const a = await send({ picked: { ticked: boxes.map((g) => g.flatMap((b, i) => b.checked ? [i] : [])), typed: field.value } })
    if (!a.sign) { yes.disabled = false; return }
    d.sign = a.sign
  }
  $('state').textContent = 'Your browser is asking for your passkey now.'
  try {
    if (d.sign) {
      const c = await navigator.credentials.get({ publicKey: { challenge: bytes(d.sign.challenge), rpId: d.rp, allowCredentials: d.sign.ids.map((id) => ({ type: 'public-key', id: bytes(id) })), userVerification: 'required', timeout: d.ms } })
      const r = c.response, a = await send({ signed: { credentialId: text(c.rawId), clientDataJSON: text(r.clientDataJSON), authenticatorData: text(r.authenticatorData), signature: text(r.signature) } })
      if (a.next) { d.make = a.next; delete d.sign; yes.textContent = 'Create the new passkey'; draw('Step 2 of 2', 'Now create the new one', 'You confirmed with the passkey you had. After this step, both can approve.') }
    } else {
      const c = await navigator.credentials.create({ publicKey: { challenge: bytes(d.make.challenge), rp: { id: d.rp, name: 'AirLock' }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: d.make.name, displayName: d.make.name }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], excludeCredentials: d.make.ids.map((id) => ({ type: 'public-key', id: bytes(id) })), authenticatorSelection: { userVerification: 'required' }, timeout: d.ms } })
      await send({ made: { id: text(c.rawId), client: text(c.response.clientDataJSON), auth: text(c.response.getAuthenticatorData()), key: text(c.response.getPublicKey()), alg: c.response.getPublicKeyAlgorithm() } })
    }
  } catch (e) { if (!over) await send({ failed: e.name }) }
  yes.disabled = false
}
const until = Date.now() + d.ms
const tick = () => {
  if (over) return
  const s = Math.max(0, Math.round((until - Date.now()) / 1000))
  $('left').textContent = Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0') + ' left'
  if (!s) finish(false, 'Too late.', 'Nothing changed. Run the command again when you are ready.')
}
tick(); setInterval(tick, 1000)
`

export const PAGE = (nonce: string, data: object): string => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AirLock</title><meta name="theme-color" content="#000503">
<style nonce="${nonce}">${STYLE}${MORE}</style>
<main><header>${MARK}<span>AirLock</span><span id="left"></span></header><div id="body"></div></main>
<script type="application/json" id="data">${JSON.stringify(data).replace(/</g, '\\u003c')}</script>
<script nonce="${nonce}">${SCRIPT}</script></html>`
