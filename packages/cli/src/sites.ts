// SPDX-License-Identifier: Apache-2.0
// `airlock trust site`: a site that a person trusts in one project, for some days, so that reading it does not lock each new session there.
// Whoever can write on that site can instruct the agent, so this takes a passkey, and never covers a site where strangers write.
import { randomBytes } from 'node:crypto'
import { homedir } from 'node:os'
import { isAbsolute, relative } from 'node:path'
import { buildReceipt } from '../../../src/wire/index'
import { terminal } from './approve'
import { repoOf } from './coverage'
import { inside } from './inspect'
import { err, GateError, oneLine, option, out } from './io'
import { confirmed, hasPasskeys, signedBy } from './passkey'
import { visible } from './pin'
import { readSites, writePending, writeSites, type SiteTrust } from './state'

const DAYS = 30
const MOST_DAYS = 90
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
/** The names of shared tools often start like this, also on a company's own site. */
const SHARED = /^(?:gist|forum|forums|community|discuss|wiki|mail|webmail|chat|paste|s3)\./
const open = (host: string): boolean => STRANGERS.test(host) || HOSTING.test(host) || SHARED.test(host)
/** Only a website under its own name. Who writes in a connected service, AirLock cannot tell. */
export const mayTrust = (source: string): boolean => /^https:\/\/[a-z0-9.-]+\.[a-z][a-z0-9-]*(?::\d+)?$/.test(source) && !open(new URL(source).hostname)
const signed = ({ origin, project, until, id }: SiteTrust): object => ({ v: 1, kind: 'site.trust', origin, project, until, id })
const running = (s: SiteTrust): boolean => Date.now() < s.until && s.until < Date.now() + (MOST_DAYS + 1) * 86_400_000

/** The sites a person trusts in the project this call runs in. Only a passkey's signature counts. */
export async function trustedSites(folder: unknown): Promise<string[]> {
  const all = readSites().filter(running)
  const project = all.length ? projectOf(folder) : undefined
  const good: string[] = []
  for (const s of all) if (s.project === project && mayTrust(s.origin) && (await signedBy(signed(s), s.proof))) good.push(s.origin)
  return good
}

function originOf(name: string): string {
  const text = /^https:\/\//i.test(name) ? name : `https://${name}`
  const url = URL.canParse(text) ? new URL(text) : undefined
  if (!url || name.includes('://') !== /^https:/i.test(name) || url.pathname !== '/' || url.search || url.hash || url.username || !/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(url.hostname)) throw new GateError('usage', 'expected the name of a site, such as docs.example.com')
  if (/(?:^|\.)xn--/.test(url.hostname)) throw new Error('this name has letters that can look like others, so it cannot be trusted')
  if (open(url.hostname)) throw new Error(`anyone can publish on ${url.hostname}, so it cannot be trusted for a whole project. You can still trust it for one session, with the code of a refused call`)
  return url.origin
}

/** `airlock trust site <host> [--days <n>]`, `airlock trust list`, `airlock trust remove <host>`. */
export async function runSites(args: readonly string[], folder = process.cwd()): Promise<number> {
  try {
    const [verb, name = '', ...rest] = args
    if (verb === 'list' && args.length === 1) {
      const all = readSites().filter(running)
      out(all.length ? `${all.map((s) => `${new URL(s.origin).host}  until ${new Date(s.until).toISOString().slice(0, 10)}  in ${visible(s.project)}`).join('\n')}\n` : 'No sites are trusted in any project.\n')
      return 0
    }
    if (verb === 'remove' && args.length === 2) {
      const all = readSites()
      const left = all.filter((s) => new URL(s.origin).host !== name.replace(/^https:\/\//, ''))
      if (left.length === all.length) throw new Error(`${oneLine(name)} is not trusted in any project`)
      writeSites(left)
      out(`${oneLine(name)} is no longer trusted in any project.\n`)
      return 0
    }
    const given = option(rest, '--days')
    const days = given === undefined ? DAYS : Number(given)
    if (verb !== 'site' || !name || !(rest.length === 0 || (rest.length === 2 && given !== undefined)) || !Number.isInteger(days) || days < 1 || days > MOST_DAYS) throw new GateError('usage', `expected: npx @victorydriveventures/airlock-mcp trust (site <host> [--days 1 to ${MOST_DAYS}] | list | remove <host>)`)
    const origin = originOf(name)
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const project = projectOf(folder)
    if (!project) throw new Error('run this in the folder of a project that uses Git')
    if (!hasPasskeys()) throw new Error('trusting a site for a whole project takes a passkey, and you have none yet. Add one, then run this again: npx @victorydriveventures/airlock-mcp passkey add <name>')
    const site: SiteTrust = { id: randomBytes(4).toString('hex'), origin, project, until: Date.now() + days * 86_400_000 }
    const text = `Site: ${origin}\nProject: ${project}\nFor: ${days} days\n\nSessions in this project may run commands and change files after reading this site.\nAnyone who can write there can then give your agent instructions that AirLock does not stop.\nOnly trust a site where strangers cannot post, also not in comments, reviews or a forum.`
    out(`${visible(text)}\n\nConfirm it with your passkey.\n`)
    const proof = await confirmed(signed(site), 'Trust this site in this project?', text)
    writePending(buildReceipt({ action: 'airlock.site.trust', taint_lineage: ['UNTRUSTED_EXTERNAL'] }, { allow: true, status: 'ALLOW', reason: `A person trusted ${origin} in one project, for ${days} days.`, reason_code: 'airlock.site.trust', blast_radius: 'HIGH', output_taint_lineage: ['UNTRUSTED_EXTERNAL'] }, 0, `cli-trust:site#${site.id}`))
    writeSites([...readSites().filter((s) => running(s) && !(s.origin === origin && s.project === project)), { ...site, proof }])
    out(`Trusted ${new URL(origin).host} in this project for ${days} days. To end it: npx @victorydriveventures/airlock-mcp trust remove ${new URL(origin).host}\n`)
    return 0
  } catch (e) {
    err(`airlock trust: ${oneLine((e as Error).message)}\n${args[0] === 'site' ? 'Nothing was saved, so this site is not trusted.\n' : ''}`)
    return e instanceof GateError ? 2 : 1
  }
}
