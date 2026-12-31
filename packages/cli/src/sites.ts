// SPDX-License-Identifier: Apache-2.0
// `airlock trust site`: a site that a person trusts in one project, for some days, so that reading it does not lock each new session there.
// Whoever can write on that site can instruct the agent, so this takes a passkey, and never covers a site where strangers write.
import { randomBytes } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { SERVICES, toolPrefixes } from '../../../src/lib/services'
import { buildReceipt } from '../../../src/wire/index'
import { terminal } from './approve'
import { repoName, repoOf } from './coverage'
import { inside } from './inspect'
import { err, GateError, oneLine, option, out } from './io'
import { confirmed, inWords, signedBy, type What } from './passkey'
import { visible } from './pin'
import { decline, suggestions, whyNow } from './suggest'
import { docsOn, readSetups, readSites, writeDocsOn, writePending, writeSetups, writeSites, type SiteTrust, type TrustSetup } from './state'

export const DAYS = 30
export const MOST_DAYS = 90
/** Anyone can publish here. The list cannot be complete, so the person is told what to look for. */
const STRANGERS = new RegExp(`(?:^|\\.)(?:${[
  'github.com githubusercontent.com githubassets.com gitlab.com bitbucket.org codeberg.org sr.ht sourceforge.net gitee.com huggingface.co kaggle.com',
  'npmjs.org npmjs.com yarnpkg.com pypi.org pythonhosted.org crates.io rubygems.org packagist.org nuget.org pkg.go.dev docker.com docker.io jsdelivr.net unpkg.com esm.sh cdnjs.com smithery.ai context7.com',
  'mail.google.com docs.google.com drive.google.com sites.google.com calendar.google.com groups.google.com forms.gle googleusercontent.com outlook.com outlook.live.com outlook.office.com outlook.office365.com sharepoint.com mail.yahoo.com proton.me icloud.com dropbox.com box.com wetransfer.com',
  'slack.com discord.com discord.gg teams.microsoft.com telegram.org t.me whatsapp.com zoom.us notion.so notion.site notion.com atlassian.net trello.com asana.com linear.app airtable.com figma.com canva.com miro.com intercom.com zendesk.com fillout.com typeform.com',
  'x.com twitter.com reddit.com linkedin.com facebook.com instagram.com threads.net threads.com tiktok.com youtube.com youtu.be bsky.app mastodon.social pinterest.com quora.com medium.com substack.com dev.to hashnode.dev tumblr.com wordpress.com blogspot.com news.ycombinator.com producthunt.com',
  'stackoverflow.com stackexchange.com superuser.com serverfault.com askubuntu.com wikipedia.org wikimedia.org fandom.com pastebin.com hastebin.com rentry.co codepen.io jsfiddle.net codesandbox.io stackblitz.com replit.com glitch.com arxiv.org yelp.com trustpilot.com ebay.com etsy.com craigslist.org',
  'google.com bing.com duckduckgo.com search.yahoo.com search.brave.com baidu.com yandex.com perplexity.ai chatgpt.com claude.ai archive.org archive.ph archive.is translate.goog bit.ly t.co tinyurl.com goo.gl ow.ly is.gd lnkd.in mzl.la',
  's3.amazonaws.com storage.googleapis.com firebasestorage.googleapis.com r.jina.ai',
  'docs.rs hub.docker.com ycombinator.com live.com office.com amazonaws.com core.windows.net',
].join(' ').replaceAll('.', '\\.').replaceAll(' ', '|')})$`)
/** On these, each name belongs to someone else, but one whole name has one owner. */
const HOSTING = /^(?:github\.io|gitlab\.io|netlify\.app|vercel\.app|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|herokuapp\.com|onrender\.com|fly\.dev)$/

/** The project a folder belongs to: its repository, the same for every worktree of it. Never a home folder or a whole disk. */
export function projectOf(folder: unknown): string | undefined {
  if (typeof folder !== 'string' || !isAbsolute(folder)) return
  try {
    const at = repoOf(folder)
    return at && !inside(at.top, homedir()) && relative(at.top, homedir()) !== '' ? at.repo : undefined
  } catch {
    return
  }
}
/**
 * Documentation that its makers publish themselves, each under a name of its own. A site with a forum, comments, or answers from readers is
 * not here, and neither is one for the packages of others. Since 0.1.24 these are read without a lock, unless the person switches that off.
 * Text on them that looks like instructions to an agent still locks the session.
 */
export const DOCS: readonly string[] = [
  'code.claude.com platform.claude.com modelcontextprotocol.io docs.github.com docs.npmjs.com docs.docker.com',
  'nodejs.org docs.python.org go.dev doc.rust-lang.org www.typescriptlang.org docs.oracle.com',
  'react.dev nextjs.org vite.dev vitest.dev playwright.dev tailwindcss.com docs.astral.sh',
  'developers.openai.com developer.mozilla.org angular.dev vuejs.org svelte.dev eslint.org docs.djangoproject.com docs.pydantic.dev reactnative.dev docs.expo.dev',
  'developers.cloudflare.com docs.aws.amazon.com docs.stripe.com kubernetes.io www.openpolicyagent.org developers.docusign.com docs.slack.dev',
  'www.w3.org www.rfc-editor.org csrc.nist.gov',
].flatMap((l) => l.split(' ')).map((h) => `https://${h}`)
/** The parts of such a site that show what a visitor made, such as shared code. These count as another place. */
const VISITORS = /^\/(?:[a-z]{2}(?:-[a-z]{2,4})?\/)?(play|playground|community|forums?|discuss(?:ions)?|showcase|snippets?|repl)(?:\/|$)/i
export function visitorsPart(url: URL): string | undefined {
  let path = url.pathname
  try {
    path = decodeURIComponent(path)
  } catch {
    /* As it is. */
  }
  const part = DOCS.includes(url.origin) ? VISITORS.exec(path.replace(/\/{2,}/g, '/'))?.[1] : undefined
  return part && `${url.origin}/${part.toLowerCase()}`
}
export const DOCS_LIST = 'docs:official'
export const CONTEXT7 = 'service:context7'
const context7 = toolPrefixes(SERVICES.find((s) => s.id === 'context7')!).map((p) => `service ${p.slice('mcp__'.length, -'__'.length)}`)
/** An owner on GitHub: only the pages that `ownerPage` knows, which strangers cannot write. */
export const OWNER = /^github:([a-z0-9](?:[a-z0-9-]{0,38}))$/
export const isContext7 = (source: string): boolean => context7.includes(source)
/** Who a repository's remotes belong to, such as `github.com/me`. Undefined when that is not certain. */
export function owners(repo: string): Set<string> | undefined {
  const text = readFileSync(join(repo, 'config'), 'utf8')
  // Another file could name more remotes.
  if (/^\s*\[include/im.test(text)) return
  const all = new Set<string>()
  for (const m of text.matchAll(/(?:^|\])[ \t]*(?:push)?url[ \t]*=[ \t]*(.*)$/gim)) {
    const at = /^"?(?:(?:https?|ssh|git):\/\/(?:[^@/\s"]*@)?([\w.-]+)(?::\d+)?\/|(?:[\w.-]+@)([\w.-]+):\/?)([\w.-]+)\/[^\s"]+"?\s*$/i.exec(m[1]!)
    if (!at) return
    all.add(`${at[1] ?? at[2]}/${at[3]}`.toLowerCase())
  }
  return all
}
/** Whether a repository inside another one is the person's own too: it has no remote, or only remotes of the same owner. */
function own(repo: string, around: string): boolean {
  try {
    const mine = owners(repo)
    if (!mine?.size) return mine !== undefined
    const theirs = owners(around)
    return theirs !== undefined && [...mine].every((o) => theirs.has(o))
  } catch {
    return false
  }
}
/** The projects around this folder's own one that can share their trust with it, nearest first. */
export function projectsAround(folder: unknown): string[] {
  const repo = projectOf(folder)
  // A submodule is kept inside the other repository's `.git`, and is often someone else's.
  if (repo === undefined || basename(repo) !== '.git') return []
  const found: string[] = []
  try {
    const top = repoOf(folder as string)!.top
    const link = join(top, '.git')
    // A folder elsewhere counts when the repository itself lists it as its worktree. A file in the folder alone could name any repository.
    if (statSync(link).isFile()) {
      const to = resolve(top, /^gitdir: (.+)$/m.exec(readFileSync(link, 'utf8'))![1]!.trim())
      if (repoName(resolve(to, readFileSync(join(to, 'gitdir'), 'utf8').trim())) !== repoName(link)) return []
    }
    let inner = repo
    for (;;) {
      const around = projectOf(dirname(dirname(inner)))
      if (around === undefined || around === inner || basename(around) !== '.git' || !inside(dirname(around), dirname(inner)) || /(?:^|[\\/])node_modules[\\/]/.test(relative(dirname(around), inner)) || !own(inner, around)) return found
      found.push(around)
      inner = around
    }
  } catch {
    return found
  }
}
/** The repositories inside a project, to show the person which ones its trust covers now. */
function reposIn(project: string): { covered: string[]; not: string[] } {
  const top = dirname(project)
  const result = { covered: [] as string[], not: [] as string[] }
  let left = 5000
  const walk = (dir: string, depth: number): void => {
    let names
    try {
      names = readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const n of names) {
      if (!n.isDirectory() || n.name.startsWith('.') || n.name === 'node_modules' || --left < 0) continue
      const at = join(dir, n.name)
      if (existsSync(join(at, '.git'))) (projectsAround(at).includes(project) ? result.covered : result.not).push(relative(top, at).replace(/\\/g, '/'))
      if (depth < 5) walk(at, depth + 1)
    }
  }
  if (basename(project) === '.git') walk(top, 1)
  return result
}
/** The names of shared tools often start like this, also on a company's own site. */
const SHARED = /^(?:gist|forum|forums|community|discuss|wiki|mail|webmail|chat|paste|s3)\./
const open = (host: string): boolean => STRANGERS.test(host) || HOSTING.test(host) || SHARED.test(host)
/** Only a website under its own name. Who writes in a connected service, AirLock cannot tell. */
export const mayTrust = (source: string): boolean => /^https:\/\/[a-z0-9.-]+\.[a-z][a-z0-9-]*(?::\d+)?$/.test(source) && !open(new URL(source).hostname)
/** The list is signed too, so a newer AirLock with a longer one does not widen what a person agreed to. */
export const signed = ({ origin, project, until, id, inside, sites, phone }: SiteTrust): object => ({ v: 1, kind: phone ? 'site.suggested' : 'site.trust', origin, project, until, id, ...(inside && { inside }), ...(sites && { sites }) })
/** What a person's trust covers. A site that a newer AirLock took off its list is out. */
export const covers = ({ origin, sites }: Pick<SiteTrust, 'origin' | 'sites'>): readonly string[] => (origin === DOCS_LIST ? (sites ?? []).filter((d) => DOCS.includes(d)) : origin === CONTEXT7 ? context7 : OWNER.test(origin) ? [origin.replace(':', ' ')] : mayTrust(origin) ? [origin] : [])
/** Whether a person could trust this source in a whole project. */
export const canTrust = (source: string): boolean => mayTrust(source) || DOCS.includes(source) || isContext7(source) || OWNER.test(source.replace(/^github /, 'github:'))
export const named = (origin: string): string => (origin === DOCS_LIST ? 'docs' : origin === CONTEXT7 ? 'context7' : OWNER.test(origin) ? origin : new URL(origin).host)
/** One signature for all that a person ticked on one page. */
export const signedSetup = ({ id, origins, projects, sites, until }: TrustSetup): object => ({ v: 1, kind: 'site.setup', id, origins, projects, until, inside: true, ...(sites && { sites }) })
/** What is left of it. */
const kept = (s: TrustSetup): string[] => s.origins.filter((o) => !s.removed?.includes(named(o)))
export const running = (s: { readonly until: number }): boolean => Date.now() < s.until && s.until < Date.now() + (MOST_DAYS + 1) * 86_400_000

/** A phone takes up a suggestion and nothing more: a site or an owner, never a whole list or a service, and never for longer than usual. */
const mayHold = (s: SiteTrust): boolean => !s.phone || ((mayTrust(s.origin) || OWNER.test(s.origin)) && s.until < Date.now() + (DAYS + 1) * 86_400_000)
/** Trust that a person signed and that still runs, one line for each place and project. */
export interface Held { readonly origin: string; readonly project: string; readonly until: number; readonly inside: boolean }
export async function trustNow(): Promise<Held[]> {
  const all: Held[] = []
  for (const s of readSites().filter(running)) if (mayHold(s) && covers(s).length && (await signedBy(signed(s), s.proof))) all.push({ origin: s.origin, project: s.project, until: s.until, inside: s.inside === true })
  for (const s of readSetups().filter(running)) if (await signedBy(signedSetup(s), s.proof)) for (const origin of kept(s)) for (const project of s.projects) all.push({ origin, project, until: s.until, inside: true })
  return all
}
/** Ends trust in one place, in every project. False when nobody trusted it. */
export function endTrust(name: string): boolean {
  const [all, setups] = [readSites(), readSetups()]
  const left = all.filter((s) => named(s.origin) !== name)
  const smaller = setups.map((s) => (kept(s).some((o) => named(o) === name) ? { ...s, removed: [...(s.removed ?? []), name] } : s))
  if (left.length === all.length && smaller.every((s, i) => s === setups[i])) return false
  writeSites(left)
  if (setups.length) writeSetups(smaller.filter((s) => kept(s).length))
  return true
}

/** The sites a person trusts in the project this call runs in, or in one around it. Only a passkey's signature counts. */
export async function trustedSites(folder: unknown): Promise<string[]> {
  const [all, setups] = [readSites().filter(running), readSetups().filter(running)]
  const project = all.length || setups.length ? projectOf(folder) : undefined
  if (project === undefined) return []
  const around = all.some((s) => s.inside === true && s.project !== project) || setups.some((s) => !s.projects.includes(project)) ? projectsAround(folder) : []
  const good: string[] = []
  for (const s of all) if ((s.project === project || (s.inside === true && around.includes(s.project))) && mayHold(s) && covers(s).length && (await signedBy(signed(s), s.proof))) good.push(...covers(s))
  for (const s of setups) if ([project, ...around].some((p) => s.projects.includes(p)) && (await signedBy(signedSetup(s), s.proof))) for (const origin of kept(s)) good.push(...covers({ origin, ...(s.sites && { sites: s.sites }) }))
  return good
}

export function originOf(name: string): string {
  const text = /^https:\/\//i.test(name) ? name : `https://${name}`
  const url = URL.canParse(text) ? new URL(text) : undefined
  if (!url || name.includes('://') !== /^https:/i.test(name) || url.pathname !== '/' || url.search || url.hash || url.username || !/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(url.hostname)) throw new GateError('usage', 'expected the name of a site, such as docs.example.com')
  if (/(?:^|\.)xn--/.test(url.hostname)) throw new Error('this name has letters that can look like others, so it cannot be trusted')
  if (open(url.hostname)) throw new Error(`anyone can publish on ${url.hostname}, so it cannot be trusted for a whole project. You can still trust it for one session, with the code of a refused call`)
  return url.origin
}

/** The project's folder, for a person to read. */
export const place = (project: string): string => (basename(project) === '.git' ? dirname(project) : project)
const some = (names: readonly string[]): string => [...names.slice(0, 12), ...(names.length > 12 ? [`${names.length - 12} more`] : [])].join('\n')

/** `airlock trust site <host> [--days <n>]`, `trust docs`, `trust service context7`, `trust github <owner>`, `airlock trust list`, `airlock trust remove <host>`. */
export async function runSites(args: readonly string[], folder = process.cwd()): Promise<number> {
  try {
    const [verb, name = '', ...rest] = args[0] === 'docs' ? ['docs', 'docs', ...args.slice(1)] : args
    if (verb === 'list' && args.length === 1) {
      const all = readSites().filter(running)
      const day = (s: { until: number }): string => new Date(s.until).toISOString().slice(0, 10)
      const lines = [
        ...all.map((s) => `${named(s.origin)}  until ${day(s)}  in ${visible(place(s.project))}${s.inside ? ', and your own repositories inside it' : ''}`),
        ...readSetups().filter(running).map((s) => `${kept(s).map(named).join(', ')}  until ${day(s)}  in these projects, and your own repositories inside them:\n${s.projects.map((p) => `  ${visible(place(p))}`).join('\n')}`),
      ]
      out(lines.length ? `${lines.join('\n')}\n` : 'No sites are trusted in any project.\n')
      const could = await suggestions()
      if (could.length) out(`\nYou could trust these, if no stranger can write there:\n${could.map((s) => `  ${named(s.origin)}  in ${visible(place(s.project))}. ${whyNow(s)}`).join('\n')}\nTo choose: npx @victorydriveventures/airlock-mcp trust, or trust never <site> to stop suggesting one.\n\n`)
      out(docsOn() ? `Official documentation of ${DOCS.length} makers is read without a lock everywhere. To switch that off: npx @victorydriveventures/airlock-mcp trust docs off\n` : 'Reading official documentation locks a session, because you switched that on. To undo it: npx @victorydriveventures/airlock-mcp trust docs on\n')
      return 0
    }
    if (verb === 'never' && args.length === 2) {
      const about = (await suggestions()).filter((s) => named(s.origin) === name.replace(/^https:\/\//, ''))
      if (!about.length) throw new Error(`${oneLine(name)} is not suggested in any project`)
      for (const s of about) decline(s.origin, [s.project])
      out(`AirLock no longer suggests ${oneLine(name)}. Nothing else changed.\n`)
      return 0
    }
    if (verb === 'remove' && args.length === 2) {
      const gone = name.replace(/^https:\/\//, ''), had = (await trustNow()).filter((h) => named(h.origin) === gone)
      if (!endTrust(gone)) throw new Error(`${oneLine(name)} is not trusted in any project`)
      // Taking it away is a no: it is not suggested there again.
      for (const h of had) decline(h.origin, [h.project])
      out(`${oneLine(name)} is no longer trusted in any project.\n`)
      return 0
    }
    if (verb === 'docs' && rest.length === 1 && rest[0] === 'off') {
      writeDocsOn(false)
      out('Reading official documentation locks a session again, like any other page.\n')
      return 0
    }
    if (verb === 'docs' && rest.length === 1 && rest[0] === 'on') {
      if (!terminal()) throw new Error('a person has to run this in a terminal')
      const what: What = { facts: [['Official documentation', DOCS.map((d) => new URL(d).host).join('\n')], ['For', 'Every session, until you switch it off']], means: 'Sessions may run commands and change files after reading these sites. Text there that looks like instructions to your agent still locks the session.' }
      out(`${visible(inWords(what))}\n\n`)
      await confirmed({ v: 1, kind: 'docs.on', sites: DOCS }, 'Read official documentation without a lock?', what)
      writeDocsOn(true)
      out(`Official documentation of ${DOCS.length} makers is read without a lock.\n`)
      return 0
    }
    if (verb === 'docs' && rest.length === 0 && docsOn()) {
      out(`Nothing to do: official documentation of ${DOCS.length} makers is already read without a lock, in every project.\n`)
      return 0
    }
    const given = option(rest, '--days')
    const days = given === undefined ? DAYS : Number(given)
    if (!(verb === 'site' || verb === 'docs' || (verb === 'service' && name === 'context7') || (verb === 'github' && OWNER.test(`github:${name.toLowerCase()}`))) || !name || !(rest.length === 0 || (rest.length === 2 && given !== undefined)) || !Number.isInteger(days) || days < 1 || days > MOST_DAYS) throw new GateError('usage', `expected: npx @victorydriveventures/airlock-mcp trust (site <host> | docs [on | off] | service context7 | github <owner>) [--days 1 to ${MOST_DAYS}], trust list, or trust remove (<host> | docs | context7 | github:<owner>)`)
    const origin = verb === 'docs' ? DOCS_LIST : verb === 'service' ? CONTEXT7 : verb === 'github' ? `github:${name.toLowerCase()}` : originOf(name)
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const project = projectOf(folder)
    if (!project) throw new Error('run this in the folder of a project that uses Git')
    const site: SiteTrust = { id: randomBytes(4).toString('hex'), origin, project, until: Date.now() + days * 86_400_000, inside: true, ...(verb === 'docs' && { sites: DOCS }) }
    const owner = name.toLowerCase()
    // What the person signs, in the words of each kind.
    const kind: { facts: Exclude<What, string>['facts']; title: string; short: string; reading: string; care: string } =
      verb === 'docs'
        ? { facts: [['Official documentation', DOCS.map((d) => new URL(d).host).join('\n')]], title: 'Trust these sites?', short: `the official documentation of ${DOCS.length} sites`, reading: 'these sites', care: '' }
        : verb === 'service'
          ? { facts: [['Service', 'Context7']], title: 'Trust Context7?', short: 'Context7', reading: 'what it answers', care: '\nAnyone can add a library to Context7 and write its text. Only do this if you accept that.' }
          : verb === 'github'
            ? { facts: [['Owner on GitHub', owner], ['In all of their repositories', 'commits, tags, releases, runs of their own pushes, and files on the main branch'], ['Not covered', 'issues, pull requests and comments, which others can write']], title: 'Trust this owner?', short: `what ${owner} publishes on GitHub`, reading: 'these pages', care: '' }
            : { facts: [['Site', origin]], title: 'Trust this site?', short: new URL(origin).host, reading: 'this site', care: '\nOnly trust a site where strangers cannot post, also not in comments, reviews or a forum.' }
    const repos = reposIn(project)
    const what: What = {
      facts: [
        ...kind.facts,
        ['Project', place(project)],
        ['Your own repositories inside it', repos.covered.length ? `${some(repos.covered)}\nand any you add there later` : 'None now. Any you add there later are covered too.'],
        ...(repos.not.length ? [['Not covered, because they may be someone else\'s', some(repos.not)] as const] : []),
        ['For', `${days} days`],
      ],
      means: `Sessions there may run commands and change files after reading ${kind.reading}.\nAnyone who can write there can then give your agent instructions that AirLock does not stop.${kind.care}`,
    }
    out(`${visible(inWords(what))}\n\nConfirm it with your passkey.\n`)
    const proof = await confirmed(signed(site), kind.title, what)
    writePending(buildReceipt({ action: 'airlock.site.trust', taint_lineage: ['UNTRUSTED_EXTERNAL'] }, { allow: true, status: 'ALLOW', reason: `A person trusted ${kind.short} in one project and their own repositories inside it, for ${days} days.`, reason_code: 'airlock.site.trust', blast_radius: 'HIGH', output_taint_lineage: ['UNTRUSTED_EXTERNAL'] }, 0, `cli-trust:site#${site.id}`))
    writeSites([...readSites().filter((s) => running(s) && !(s.origin === origin && s.project === project)), { ...site, proof }])
    out(`Trusted ${kind.short} in this project and your own repositories inside it, for ${days} days. To end it: npx @victorydriveventures/airlock-mcp trust remove ${named(site.origin)}\n`)
    return 0
  } catch (e) {
    err(`airlock trust: ${oneLine((e as Error).message)}\n${['site', 'docs', 'service', 'github'].includes(args[0] ?? '') ? 'Nothing was saved, so nothing more is trusted.\n' : ''}`)
    return e instanceof GateError ? 2 : 1
  }
}
