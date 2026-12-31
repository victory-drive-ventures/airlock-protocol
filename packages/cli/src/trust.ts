// SPDX-License-Identifier: Apache-2.0
// `airlock trust`: a person says that what this session read came from sites or services they trust, for the rest of the session.
// The session's mark is never taken away. Each mark also has its sources, and the gate looks past the mark only while a person's
// trust covers every one of them. A source that is not certain is `?`, which nobody can trust: a search shows text from anyone, and
// a program can fetch from anywhere. Commands that can destroy work still wait, and nothing here covers AirLock's own controls.
import type { StepUpCounterSignature } from '@airlock/tarmac'
import { randomBytes } from 'node:crypto'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { openAsk, show, signedCall, terminal } from './approve'
import { buildReceipt } from '../../../src/wire/index'
import { SERVICES, toolPrefixes } from '../../../src/lib/services'
import { addressesIn, chromeAddresses, fetches, isLocal, isPageScript, opensFirst, pageScriptUrls, script, SHELLS } from './inspect'
import { err, GateError, oneLine, out } from './io'
import { ghSource, ownerSource, ownsHere, webPage } from './ownrepo'
import { confirmed, inWords, signedBy, type What } from './passkey'
import { runTrustSetup } from './trustsetup'
import { DOCS, isContext7, mayTrust, projectOf, projectsAround, runSites, trustedSites, visitorsPart } from './sites'
import { noteUse, originFor } from './suggest'
import { BY_ID } from './toolmap'
import { answeredAsk, docsOn, dropNameless, pageMark, readCauses, readPages, readReads, readSources, readTrusts, writePages, writePending, writeTrust } from './state'

export const UNKNOWN = '?'
const HOURS = 12
const CHROME = 'mcp__claude-in-chrome__'
/** The browser inside the Claude desktop app, which lists its tabs like Claude in Chrome. */
const BUILT_IN = 'mcp__Claude_Browser__'
const PLAYWRIGHT = 'mcp__playwright__'
const BROWSERS = [CHROME, BUILT_IN, PLAYWRIGHT]
const browserOf = (tool: string): string | undefined => BROWSERS.find((p) => tool.startsWith(p))
/** In these the page cannot change, so what is known about it still holds. */
const STAYS = new Set(['tabs_context_mcp', 'tabs_close_mcp', 'find', 'get_page_text', 'read_page', 'read_console_messages', 'read_network_requests', 'resize_window', 'list_connected_browsers', 'browser_console_messages', 'browser_find', 'browser_network_request', 'browser_network_requests', 'browser_take_screenshot', 'browser_resize', 'browser_emulate_media'])

/** An empty tab. It brings no text, but it is known, unlike no answer at all. */
const BLANK = 'about:blank'
const quiet = (s: string): boolean => s === BLANK || isLocal(s)

/** The site of an address: scheme, name and port. Without encryption anyone on the way can write the page, except on this computer. */
export function site(address: string): string {
  const text = /^[a-z][a-z0-9+.-]*:/i.test(address) ? address : `https://${address}`
  if (!URL.canParse(text)) return UNKNOWN
  const url = new URL(text)
  // A bare number, or a name in letters that may only look familiar, does not tell a person whose site it is.
  if (!isLocal(url.href) && /^\[|^\d+(?:\.\d+){3}$|(?:^|\.)xn--/.test(url.hostname)) return UNKNOWN
  if (url.protocol === 'file:') return isLocal(text) ? 'file://' : UNKNOWN
  const visitors = visitorsPart(url)
  if (visitors) return visitors
  return url.protocol === 'https:' || (url.protocol === 'http:' && isLocal(url.href)) ? url.origin : UNKNOWN
}

/** What a browser shows at this address. Of GitHub, the pages that only their owner writes count as the owner's. */
function shownPage(address: string): string {
  const page = webPage(address)
  return page ? `github ${page.owner}` : site(address)
}

/** Options of curl, Invoke-RestMethod and Invoke-WebRequest that add no address: alone, and with a value. */
const FLAG = /^(?:-[sSfIivgL#]+|--(?:silent|show-error|fail|head|include|compressed|location|globoff|retry-all-errors)|-(?:UseBasicParsing|SkipHttpErrorCheck))$/i
const VALUE = /^(?:-[sSfIivgL]*[oHwAmDC]|--(?:request|data|data-raw|json|output|dump-header|continue-at|header|write-out|user-agent|max-time|connect-timeout|retry|retry-delay)|-(?:Headers|TimeoutSec|UserAgent|OutFile|ErrorAction|Method|Uri))$/i
/** Whether curl's own settings on this computer lead somewhere else. */
const ownCurlrc = (): boolean => ['.curlrc', '_curlrc', '.config/curlrc'].some((f) => /^\s*-{0,2}(?:url|proxy|preproxy|socks\w*|connect-to|resolve|config|next)\b|^\s*-[xK]/im.test(script(join(homedir(), f)) ?? ''))
/** Where a command gets its outside text, when it names every address. A site that sends the request on to another one answers for it. */
function fromCommand(args: unknown, hidden: boolean, folder: unknown): string[] {
  // It downloads in a script that it runs, which this does not read.
  if (hidden) return [UNKNOWN]
  // An alias, or settings from another place, can send the same words to another site.
  const said = JSON.stringify(args)
  if (/\balias\b|\b(?:set|new)-alias\b|curlrc|\b(?:HOME|CURL_HOME|XDG_CONFIG_HOME|(?:https?|all)_proxy)=/i.test(said) || ownCurlrc()) return [UNKNOWN]
  const all: string[] = []
  for (const { name, rest } of fetches(args)) {
    // Only this form: any other option could change what it asks, or whom.
    const page = name === 'gh' && rest[0] === 'api' && /^\/?repos\//.test(rest[1] ?? '') && (rest.length === 2 || (rest.length === 4 && /^(?:-q|--jq)$/.test(rest[2]!))) ? `https://api.github.com/${rest[1]!.replace(/^\//, '')}` : undefined
    const whose = page && !/GH_(?:HOST|REPO|CONFIG)/.test(JSON.stringify(args)) ? ownerSource(page, folder, BLANK) : name === 'gh' ? ghSource(rest, JSON.stringify(args), folder, BLANK) : undefined
    if (whose) {
      all.push(whose)
      continue
    }
    // Its first word is a command of its own, not an extension, and it asks GitHub unless it names another host.
    if (name === 'gh' && /^(?:api|repo|issue|pr|release|run|search|gist|workflow|label|auth)$/.test(rest[0] ?? '') && !rest.some((w) => /:\/\/|^\$|^--hostname/.test(w)) && !/GH_(?:HOST|REPO|CONFIG)/.test(JSON.stringify(args))) {
      all.push('https://github.com')
      continue
    }
    // Anyone can publish there. Another registry has another name, which these words do not always say.
    if (/^(?:npm|pnpm|yarn|bun)$/.test(name) && !/registry/i.test(JSON.stringify(args))) {
      all.push('https://registry.npmjs.org')
      continue
    }
    if (!/^(?:curl|irm|iwr|invoke-restmethod|invoke-webrequest)$/.test(name)) return [UNKNOWN]
    let named = false
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i]!
      if (/^-uri$/i.test(w)) continue
      // `-x` is a proxy, and `-X` is not.
      if ((VALUE.test(w) && !/^-[a-z]*[hdMc]$/.test(w)) || /^-[sSfL]*[Xd]$/.test(w) || /^\d?>>?$/.test(w)) i++
      // The name of the site has to be there in full. What comes after it may still be worked out by the shell.
      else if (/^https?:\/\/(?:[\w-]+\.)*[\w-]+(?::\d+)?(?:[/?#]|$)/i.test(w)) {
        all.push(ownerSource(w, folder, BLANK) ?? site(w.split(/[?#$`{}[\]*]/)[0]!))
        named = true
      } else if (!FLAG.test(w) && !/^\d?>/.test(w)) return [UNKNOWN]
    }
    if (!named) return [UNKNOWN]
  }
  return all.length ? all : [UNKNOWN]
}

/** Steps with the mouse and keyboard: these stay on the page, and those only say that they were done. */
const LOOKS = /^(?:screenshot|wait|scroll|scroll_to|zoom|hover)$/
const SILENT = /^(?:wait|hover|left_click|right_click|double_click|triple_click|left_click_drag|type|key)$/
/** Whether several steps may read a page that is gone by the end: the answer names only the pages that are open then. */
function passesThrough(tool: string, args: unknown): boolean {
  const steps = (args as { actions?: unknown } | null)?.actions
  if (!tool.endsWith('__browser_batch') || !Array.isArray(steps)) return false
  let left = false, seen = false
  for (const step of steps as ({ name?: unknown; input?: { action?: unknown } } | null)[]) {
    const name = String(step?.name ?? '').replace(/^.*__/, ''), action = String(step?.input?.action)
    const stays = name === 'computer' ? LOOKS.test(action) : STAYS.has(name) && name !== 'tabs_close_mcp'
    // Setting a field of the page that was just read is seldom a way to another page. One that wants to be gone by the end can also go by itself.
    // A new tab is empty, and leaves the others as they are.
    if (name === 'tabs_create_mcp') continue
    if (!stays && seen && name !== 'form_input') return true
    // The page that a navigation opens is named in the call.
    if (!stays) left = name !== 'navigate' && name !== 'tabs_close_mcp'
    if (left && !(name === 'computer' ? SILENT.test(action) : name === 'form_input' || name === 'file_upload')) seen = true
  }
  return false
}

/** Claude's own places for pages and documents, which hold what people wrote there, like any other service. */
const OWN = /^(?:claude-artifacts|claude_ai_Claude_Docs)$/
/** Where the outside content of this call comes from. `hidden`: a command that also downloads in a script it runs. */
export function sourcesOf(session: string, { tool, args, cwd }: { tool: string; args: unknown; cwd?: unknown }, hidden = false): string[] {
  // Neither says where its text comes from.
  if (tool === `${BUILT_IN}preview_logs` || (tool === 'Monitor' && (args as { ws?: unknown } | null)?.ws !== undefined)) return [UNKNOWN]
  const browser = browserOf(tool)
  if (browser && isPageScript(tool)) {
    const open = readPages(session, browser) ?? [UNKNOWN]
    const first = opensFirst(args)
    const named = pageScriptUrls(args, first || open.every(quiet))?.map(site)
    // A script in one of the owner's pages can also ask for the others, which strangers write.
    return named ? [...named, ...(first ? [] : open.map((p) => (p.startsWith('github ') ? 'https://github.com' : p)))] : [UNKNOWN]
  }
  if (browser) {
    const named = (browser === CHROME || tool === `${BUILT_IN}browser_batch` ? chromeAddresses(tool, args) : addressesIn(args).urls).map(shownPage)
    if (passesThrough(tool, args)) named.push(UNKNOWN)
    // The answer to one navigation shows the new page only. Several steps may first show the page that is open now.
    return named.length && /navigate$/.test(tool) ? named : [...named, ...(readPages(session, browser) ?? [UNKNOWN])]
  }
  if (SHELLS.has(tool)) return fromCommand(args, hidden, cwd)
  const { urls, searches } = addressesIn(args)
  const server = /^mcp__(.+?)__/.exec(tool)?.[1]
  // Anthropic's own documentation, which comes with Claude Code.
  if (tool.startsWith('mcp__plugin_claude-platform_docs__')) return ['https://platform.claude.com']
  const known = SERVICES.find((k) => toolPrefixes(k).some((p) => tool.startsWith(p)))
  if (known && known.category !== 'Web') return [`service ${server}`]
  // A search of the web brings text from anyone.
  if (searches.length || /search/i.test(tool)) return [UNKNOWN]
  // This one only fetches the page that it names.
  if (tool === 'WebFetch') return urls.length ? urls.map((u) => ownerSource(u, cwd, BLANK) ?? site(u)) : [UNKNOWN]
  if (urls.length) return urls.map(site)
  // A connector with only an id may be one that reads the whole web.
  if (BY_ID.test(tool)) return [UNKNOWN]
  // The person's own server, with a rule they made. The tools of Claude's apps can show anything.
  return [server === undefined || known || (!OWN.test(server) && /^(?:terminal|claude|ccd_|plugin_|scheduled-tasks|mcp-registry)/i.test(server)) ? UNKNOWN : `service ${server}`]
}

/** What Playwright had named before the call that is running now. */
const LAST = `${PLAYWRIGHT}last`
/** Before a call that can lead to another page: until the browser says where it is, nobody knows. */
export function leavesPage(session: string, tool: string): void {
  const browser = browserOf(tool)
  if (browser === PLAYWRIGHT) {
    // Its answer names the page only when it is not the one that it named last. After an answer that never came, nobody knows which that was.
    const now = readPages(session, browser)
    const said = now?.filter((p) => p !== UNKNOWN)
    writePages(session, LAST, said?.length ? said : [UNKNOWN])
  }
  if (browser && (browser === PLAYWRIGHT || !STAYS.has(tool.slice(browser.length)))) writePages(session, browser, [UNKNOWN])
}

/** The pages that are open, as the browser itself reports them after the call. Text from a page can only add to them. */
export function openPages(tool: string, response: unknown): string[] | undefined {
  const blocks = Array.isArray(response) ? response : (response as { content?: unknown } | null)?.content
  const texts = (Array.isArray(blocks) ? blocks : []).map((b) => (b as { text?: unknown } | null)?.text).filter((t): t is string => typeof t === 'string')
  let found: (string | undefined)[]
  if (tool.startsWith(CHROME) || tool.startsWith(BUILT_IN)) {
    // It adds this list after everything the page said.
    let end = texts.length - 1
    while (end > 0 && /^(?:<system-reminder>You used a single tool call|\nTab context \(from front-loaded )/.test(texts[end]!)) end--
    const last = texts[end]
    if (!last || !/^\s*Tab Context:\n/.test(last)) return
    // An empty list says that no tab is open.
    if (/- Available tabs:\s*$/.test(last)) return [BLANK]
    found = last.split('\n').filter((l) => /^\s*\S? ?tabId [\w-]+:/.test(l)).map((l) => (/\("([^"\s]+)"\)\s*$/.exec(l) ?? /" \((https?:[^"\s()]+)\)\s*$/.exec(l))?.[1])
  } else found = texts.flatMap((t) => [...t.matchAll(/^- Page URL: (.*)$/gm)].map((m) => m[1]!.trim()))
  if (!found.length) return
  const pages = [...new Set(found.flatMap((u) => (u === undefined ? [UNKNOWN] : /^(?:about:blank|chrome:\/\/newtab\/?)$/.test(u) ? [] : [shownPage(u)])))]
  return pages.length ? pages : [BLANK]
}
/** Whether this is a whole answer of Playwright's, which has a heading for each part. */
const answered = (response: unknown): boolean => Array.isArray(response) && response.length > 0 && /^### (?:Result|Ran Playwright code)\n/.test(String((response[0] as { text?: unknown } | null)?.text ?? ''))
/** Playwright refused these before it did anything, in its own words. A script can make up any error, so its errors do not count. */
const REFUSED = /^(?:Error: )?### Error\n(?:Invalid arguments for tool |Error: Browser is already in use for |Error: Access to "file:" protocol is blocked\. |Error: "[^"\n]*" does not match any elements\.\s*$)/
/** After a browser tool failed: whether the page is still the one before. */
export function noteFailure(session: string, tool: string, error: unknown, call?: string): void {
  if (browserOf(tool) !== PLAYWRIGHT || typeof error !== 'string' || error.length > 8000 || !/^(?:Error: )?### Error\n/.test(error) || /^(?:### (?!Error$)|- Page URL:)/m.test(error)) return
  const before = readPages(session, LAST)
  if (isPageScript(tool) || !REFUSED.test(error)) {
    // The page may be another one now. Playwright has not said so yet, and will with its next answer.
    if (before && !before.includes(UNKNOWN)) writePages(session, PLAYWRIGHT, [UNKNOWN, ...before])
    return
  }
  if (call !== undefined) dropNameless(session, call)
  // Without a browser of its own, this server has no page open.
  if (/already in use/.test(error.slice(0, 60))) writePages(session, PLAYWRIGHT, [BLANK])
  else if (before && !before.includes(UNKNOWN)) writePages(session, PLAYWRIGHT, before)
}
/** After a browser tool ran. Returns the pages it led to, which are outside content too. `call` is the key of the call: when nobody knew
 * the page before it, the answer now names it. Only a batch may have shown more pages than the last one. */
export function notePages(session: string, tool: string, response: unknown, call?: string, args?: unknown): string[] {
  const browser = browserOf(tool)
  if (!browser) return []
  const before = browser === PLAYWRIGHT ? readPages(session, LAST)?.filter((p) => p !== UNKNOWN) : undefined
  const now = openPages(tool, response) ?? (before?.length && answered(response) ? before : undefined)
  const stays = STAYS.has(tool.slice(browser.length))
  if (!now) return []
  const pages = stays && browser === PLAYWRIGHT ? [...new Set([...now, ...(before ?? [])])] : now
  // A script of the agent can have been to pages that are gone now.
  const wandered = tool.endsWith('__browser_batch') || (isPageScript(tool) && pageScriptUrls(args, [...pages, ...(before ?? [UNKNOWN])].every(quiet)) === undefined)
  if (call !== undefined && !wandered && !pages.includes(UNKNOWN)) dropNameless(session, call)
  writePages(session, browser, pages.includes(UNKNOWN) ? [UNKNOWN] : pages)
  return pages
}

export interface Trust {
  readonly id: string
  readonly sources: readonly string[]
  readonly until: number
  readonly proof?: StepUpCounterSignature
  /** A short unlock from a phone: the records of what had no name when the person looked. What the session reads later has another record. */
  readonly marks?: readonly string[]
  /** From a phone, one signature covers this call and the trust. */
  readonly call?: { readonly mac: string; readonly id: string; readonly until: number }
}
const signed = (session: string, { id, sources, until, marks, call }: Trust): object => (call ? signedCall(session, call.mac, call.id, call.until, { sources, until, marks }) : { v: 1, kind: 'session.trust', session, id, sources, until })

async function trusted(session: string): Promise<{ sources: Set<string>; marks: Set<string> }> {
  const [sources, marks] = [new Set<string>(), new Set<string>()]
  for (const t of readTrusts<Trust>(session)) {
    // Nothing but a signature can answer for what has no name.
    if (Date.now() >= t.until || (t.marks && !t.call) || !(await signedBy(signed(session, t), t.proof))) continue
    for (const s of t.sources) sources.add(s)
    for (const m of t.marks ?? []) marks.add(m)
  }
  sources.delete(UNKNOWN)
  return { sources, marks }
}
const lost = (session: string): string[] => BROWSERS.filter((b) => readPages(session, b)?.includes(UNKNOWN))
/** A click may have led anywhere, until the browser has answered. */
export const moved = (session: string): boolean => lost(session).length > 0
/** What stands between this session and trust: its sources that nobody has trusted. Empty when a person's trust covers them all.
 * A page from this computer, such as the project's own site, counts as little as it does for curl. */
export async function untrusted(session: string, folder?: unknown): Promise<string[]> {
  const reads = readReads(session)
  if (!reads.length) return [UNKNOWN]
  const { sources, marks } = readTrusts<Trust>(session).length ? await trusted(session) : { sources: new Set<string>(), marks: new Set<string>() }
  const always = await trustedSites(folder)
  for (const s of always) sources.add(s)
  if (always.length) noteUse([projectOf(folder), ...projectsAround(folder)].filter((p) => p !== undefined), always.filter((s) => reads.some((r) => r.source === s)).flatMap((s) => originFor(s) ?? []))
  if (docsOn()) for (const s of DOCS) sources.add(s)
  // A browser shows the pages of the project's own owner, which curl reads without a lock too.
  for (const { source } of reads) if (source.startsWith('github ') && !sources.has(source) && ownsHere(source.slice(7), folder)) sources.add(source)
  const moving = lost(session).some((b) => !marks.has(pageMark(session, b)))
  return [...new Set([...reads.filter((r) => !sources.has(r.source) && !quiet(r.source) && !marks.has(r.name)).map((r) => r.source), ...(moving ? [UNKNOWN] : [])])].sort()
}
/**
 * What a phone could unlock for a few minutes: everything this session has read until now, when some of it has no name. What it reads
 * later from a place without a name locks it again. Not when something looked like instructions to the agent, or came in without a record.
 */
export async function unlockable(session: string, folder?: unknown): Promise<{ sources: string[]; marks: string[]; by: string[] } | undefined> {
  const doubt = await untrusted(session, folder)
  if (!doubt.includes(UNKNOWN) && doubt.length <= MOST_NAMES) return
  const nameless = readReads(session).filter((r) => r.source === UNKNOWN)
  const causes = readCauses(session)
  if (!readSources(session).length || nameless.some((r) => !r.name.startsWith('call-')) || causes.some((c) => c.by === SIGNS)) return
  const by = nameless.map((r) => causes.find((c) => c.name === r.name)?.by ?? 'something AirLock has no record of')
  return { sources: doubt.filter((s) => s !== UNKNOWN), marks: [...nameless.map((r) => r.name), ...lost(session).map((b) => pageMark(session, b))].sort(), by: [...new Set(by)] }
}

/** What stands where the tool's name would, for text that seems to talk to the agent. */
export const SIGNS = 'text that looked like instructions to your agent'
const MOST_NAMES = 8
export const shown = (s: string): string => s.replace(/^service /, 'the service ').replace(/^github (.*)$/, 'what $1 publishes on GitHub').replace(/^https:\/\//, '')
/** What a call used to reach outside content, in names that nobody outside can choose: the tool, and for a shell the programs that download. */
export function causeOf(tool: string, args: unknown): string {
  const name = oneLine(tool).slice(0, 80)
  if (!SHELLS.has(tool)) return name
  const programs = [...new Set(fetches(args).map((f) => f.name))].filter((p) => /^[\w.-]{1,30}$/.test(p)).slice(0, 3)
  return `${name} (${programs.length ? programs.join(', ') : 'a script it ran'})`
}
/** When this session was locked, and by what: the oldest cause that still counts. A lock older than the last unlock would mean that the unlock did not work. */
export async function lockedBy(session: string, doubt: readonly string[]): Promise<string | undefined> {
  const { marks } = await trusted(session)
  const causes = readCauses(session).filter((c) => doubt.includes(c.source) && !marks.has(c.name ?? '')).sort((a, b) => a.at - b.at), [first] = causes
  if (!first) return
  const at = new Date(first.at), two = (n: number): string => String(n).padStart(2, '0')
  const day = Date.now() - first.at > 12 * 3_600_000 ? `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())} ` : ''
  return `Locked at ${day}${two(at.getHours())}:${two(at.getMinutes())} by ${first.by}, which read ${first.source === UNKNOWN ? 'something whose source AirLock cannot name' : shown(first.source)}.${causes.some((c) => c.source === UNKNOWN && c.by.endsWith('__browser_batch')) ? BATCH : ''}`
}
const BATCH = ' Several browser steps in one call can show a page that is gone by the end. To keep the page known, put the step that reads last, and click in the next call.'
/** Told to the agent beside the approval of one call. */
export const trustHint = (sources: readonly string[], id: string): string | undefined =>
  !sources.length || sources.includes(UNKNOWN) || sources.length > MOST_NAMES ? undefined : `Or, if they trust ${sources.map(shown).join(', ')} for the rest of this session: npx @victorydriveventures/airlock-mcp trust ${id}`

/** What a person could trust for this session, or nothing when one of its sources has no name. */
export async function nameable(session: string, folder?: unknown): Promise<string[]> {
  const sources = await untrusted(session, folder)
  return sources.includes(UNKNOWN) || sources.length > MOST_NAMES ? [] : sources
}
export function keepTrust(session: string, trust: Trust, hours: number): void {
  const kind = trust.marks ? 'airlock.session.unlock' : 'airlock.session.trust'
  const what = trust.marks ? `A person unlocked this session from their phone for ${Math.round(hours * 60)} minutes, for what it had read until then.` : `A person trusted what this session read from ${trust.sources.map(shown).join(', ')}, for up to ${hours} hours.`
  const receipt = buildReceipt({ action: kind, taint_lineage: ['UNTRUSTED_EXTERNAL'] }, { allow: true, status: 'ALLOW', reason: what, reason_code: kind, blast_radius: 'HIGH', output_taint_lineage: ['UNTRUSTED_EXTERNAL'] }, 0, `cli-trust#${session.slice(0, 12)}-${randomBytes(4).toString('hex')}`)
  writePending(receipt)
  writeTrust(session, trust.id, trust)
}

/** `airlock trust <code>`: the code of a refused call names its session. Alone, it opens the page for whole projects. */
export async function runTrust(args: readonly string[]): Promise<number> {
  if (args.length === 0 || args[0] === '--days') return runTrustSetup(args)
  if (['site', 'docs', 'service', 'github', 'list', 'remove', 'never'].includes(args[0] ?? '')) return runSites(args)
  try {
    const [id = ''] = args
    if (args.length !== 1 || !/^[0-9a-f]{8}$/.test(id)) throw new GateError('usage', 'expected: npx @victorydriveventures/airlock-mcp trust, to choose what you trust in your projects, or trust <code>, with the code from a refusal')
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const ask = openAsk(id)
    const sources = await untrusted(ask.session)
    if (sources.includes(UNKNOWN)) throw new Error('this session also read something whose source AirLock cannot name, such as a web search, or something that looked like instructions to your agent, so it cannot be trusted as a whole. You can still approve the one call')
    if (!sources.length) throw new Error('you already trust everything this session has read')
    const until = Date.now() + HOURS * 3_600_000
    const what: What = {
      facts: [['This session read', sources.map(shown).join('\n')], ['For', `This session only, for up to ${HOURS} hours`]],
      means: 'If you trust these, it may run commands and change files after reading them.\nAnyone who can write there can then give your agent instructions that AirLock does not stop. On sites such as\ngithub.com, that is everyone. Commands that can destroy work still wait for you.',
    }
    const text = `${inWords(what)}\n`
    out(`${text}\nThe call that was refused:\n\n${show(ask).slice(0, 4000)}\n\n`)
    const trust: Trust = { id: randomBytes(4).toString('hex'), sources, until }
    const proof = await confirmed(signed(ask.session, trust), 'Trust these for this session?', what)
    keepTrust(ask.session, { ...trust, proof }, HOURS)
    answeredAsk(ask)
    out('Trusted. Tell your agent to try again. To end it: npx @victorydriveventures/airlock-mcp approve revoke\n')
    const docs = sources.filter((s) => DOCS.includes(s))
    if (docs.length) out(`\nOfficial documentation can be trusted in a project all at once, with a passkey: npx @victorydriveventures/airlock-mcp trust docs\n`)
    if (sources.some(isContext7)) out(`\nContext7 can be trusted in one project, with a passkey: npx @victorydriveventures/airlock-mcp trust service context7\n`)
    for (const s of sources.filter((x) => x.startsWith('github '))) out(`\nThe commits, releases and main branch of one owner on GitHub can be trusted in a project, with a passkey: npx @victorydriveventures/airlock-mcp trust ${s}\n`)
    const own = sources.filter((s) => mayTrust(s) && !docs.includes(s))
    if (own.length) out(`\nIf you run one of these sites, or trust its owner, you can trust it in one project, with a passkey: npx @victorydriveventures/airlock-mcp trust site <site>\n${own.map((s) => `  ${shown(s)}`).join('\n')}\n`)
    return 0
  } catch (e) {
    err(`airlock trust: ${oneLine((e as Error).message)}\n`)
    return e instanceof GateError ? 2 : 1
  }
}
