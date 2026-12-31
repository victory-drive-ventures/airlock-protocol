// SPDX-License-Identifier: Apache-2.0
// `airlock trust`, alone: one page where a person ticks what their agents may read without a lock, and in which projects. One passkey
// signature covers exactly that. What is on this computer only suggests: the address in the person's Git settings, the folders their agents
// know, and where those come from. A copied project can influence some of that, so an owner that it names is ticked beforehand only when
// this computer has pushed there.
import { randomBytes } from 'node:crypto'
import { readdirSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { buildReceipt } from '../../../src/wire/index'
import { fromOutside } from './localfile'
import { terminal } from './approve'
import { gitAt } from './git'
import { err, GateError, oneLine, option, out } from './io'
import { chosen, localKeys, runPasskey } from './passkey'
import type { Pick } from './passkeypage'
import { visible } from './pin'
import { CONTEXT7, covers, DAYS, DOCS, DOCS_LIST, mayTrust, MOST_DAYS, named, originOf, OWNER, owners, place, projectOf, projectsAround, running, signedSetup } from './sites'
import { saved, SPAN_DAYS, stopsIn, type Stop } from './stops'
import { declined, FEWEST_STOPS } from './suggest'
import { docsOn, readSetups, writePending, writeSetups, type TrustSetup } from './state'

const MOST_PROJECTS = 30
const MOST_OWNERS = 5
const MOST_SITES = 20
/** Sites that stopped the projects: how many to show. */
const MOST_FOUND = 5
/** Many people have an address there, so it says nothing about whose site it is. */
const FREEMAIL = /^(?:(?:gmail|googlemail|ymail|rocketmail|msn|aol|icloud|me|mac|protonmail|pm|proton|tutanota|tuta|fastmail|hey|mail|zoho|qq|163|126|naver|web|comcast|verizon|att|cox|sbcglobal|duck)\.[a-z]+|(?:outlook|hotmail|live|yahoo|gmx|yandex)\.[a-z.]+|(?:.+\.)?noreply\.github\.com|mail\.ru)$/

const read = (file: string): string => {
  try {
    return readFileSync(file, 'utf8')
  } catch {
    return ''
  }
}
/** The folders in which Claude Code and Codex were used, from their own settings. Nothing else in those files is looked at. */
function knownFolders(): string[] {
  const found: string[] = []
  try {
    const { projects } = JSON.parse(read(join(process.env.CLAUDE_CONFIG_DIR?.trim() || homedir(), '.claude.json')) || '{}') as { projects?: object }
    found.push(...Object.keys(projects ?? {}))
  } catch {
    /* It only suggests. */
  }
  for (const m of read(join(process.env.CODEX_HOME?.trim() || join(homedir(), '.codex'), 'config.toml')).matchAll(/^\s*\[projects\.(?:'([^'\n]+)'|("(?:[^"\\\n]|\\.)+"))\]/gm)) {
    try {
      found.push(m[1] ?? (JSON.parse(m[2]!) as string))
    } catch {
      /* The same. */
    }
  }
  return found
}
/** The folder as the disk spells it: a project's own name here is in small letters on Windows. */
function spelled(project: string): string {
  try {
    return realpathSync.native(place(project))
  } catch {
    return place(project)
  }
}
/** The projects to show, the one of this folder first. One that shares the trust of a project around it is left out. */
function projects(folder: string, before: readonly string[]): string[] {
  const all = [...new Set([folder, ...before.map(place), ...knownFolders()].map(projectOf).filter((p) => p !== undefined))]
  return all.filter((p) => !(basename(p) === '.git' && projectsAround(dirname(p)).some((a) => all.includes(a)))).slice(0, MOST_PROJECTS)
}
/** The person's own site, by the address in their Git settings. */
function ownSite(folder: string): string | undefined {
  for (const from of [folder, homedir()]) {
    try {
      const host = /^[^@\s]+@([a-z0-9.-]+)$/.exec(gitAt(from, ['config', '--get', 'user.email'], 3000).toString('utf8').trim().toLowerCase())?.[1]
      if (host && !FREEMAIL.test(host) && mayTrust(`https://${host}`)) return host
    } catch {
      /* No address there. */
    }
  }
  return
}
/** The repositories in a project's folder and a few levels below it. Only names are looked at, and only so many. */
function reposIn(repo: string): string[] {
  const found = [repo]
  if (basename(repo) !== '.git') return found
  let level = [dirname(repo)], seen = 0
  for (let depth = 0; depth < 4 && level.length; depth++) {
    const next: string[] = []
    for (const dir of level) {
      if (++seen > 400) return found
      try {
        for (const e of readdirSync(dir, { withFileTypes: true })) {
          if (!e.isDirectory() || /^(?:node_modules|vendor|target|dist|build)$/.test(e.name)) continue
          if (e.name === '.git') found.push(join(dir, '.git'))
          else if (!e.name.startsWith('.')) next.push(join(dir, e.name))
        }
      } catch {
        /* A folder that cannot be read suggests nothing. */
      }
    }
    level = next
  }
  return [...new Set(found)]
}
/** Whether this computer has pushed to this repository. Git notes that here, and a copy of someone's project does not bring it along. */
function pushed(repo: string): boolean {
  if (fromOutside(join(dirname(repo), 'x'))) return false
  try {
    const logs = join(repo, 'logs', 'refs', 'remotes')
    return readdirSync(logs, { recursive: true, withFileTypes: true }).some((e) => e.isFile() && /\tupdate by push$/m.test(read(join(e.parentPath, e.name))))
  } catch {
    return false
  }
}
function githubOwners(projects: readonly string[]): { owner: string; at: string[]; mine: boolean }[] {
  const all = new Map<string, string[]>()
  const mine = new Set<string>()
  for (const repo of new Set(projects.flatMap(reposIn))) {
    try {
      for (const o of owners(repo) ?? []) {
        const owner = /^github\.com\/(.+)$/.exec(o)?.[1]
        if (!owner || !OWNER.test(`github:${owner}`)) continue
        all.set(owner, [...(all.get(owner) ?? []), basename(spelled(repo))])
        // With more than one owner, it does not say to whom.
        if (owners(repo)!.size === 1 && pushed(repo)) mine.add(owner)
      }
    } catch {
      /* A repository without settings names nobody. */
    }
  }
  return [...all].map(([owner, at]) => ({ owner, at, mine: mine.has(owner) })).sort((a, b) => Number(b.mine) - Number(a.mine) || b.at.length - a.at.length).slice(0, MOST_OWNERS)
}

interface Offer extends Pick {
  origins: readonly string[]
}
/** What each offer would have saved, and the sites that stopped these projects most and are not on the list yet. An agent can be led to a site, so
 * none of those is ticked. */
function withStops(all: readonly Offer[], stops: readonly Stop[], repos: readonly string[]): Offer[] {
  const sources = (origin: string): readonly string[] => covers({ origin, sites: DOCS })
  const listed = new Set(all.flatMap((o) => o.origins.flatMap(sources)))
  const single = new Set(stops.flatMap((s) => (s.sources.length === 1 && !listed.has(s.sources[0]!) ? s.sources : [])))
  const more = [...single].map((s) => ({ s, origin: s.replace(/^github /, 'github:'), n: saved(stops, [s]) })).filter(({ s, origin, n }) => n >= FEWEST_STOPS && (mayTrust(s) || OWNER.test(origin)) && !repos.every((p) => declined(origin, p)))
  const found = more.sort((a, b) => b.n - a.n).slice(0, MOST_FOUND).map(({ origin }): Offer => ({ name: OWNER.test(origin) ? `What ${origin.slice(7)} publishes on GitHub` : named(origin), note: 'Your agents have read this. Tick it only if no stranger can write there, also not in comments.', on: false, origins: [origin] }))
  return [...all, ...found].map((o) => {
    const n = saved(stops, o.origins.flatMap(sources))
    return n ? { ...o, note: `${o.note} It would have prevented ${n} ${n === 1 ? 'stop' : 'stops'} in the last ${SPAN_DAYS} days.` } : o
  })
}
/** What to show. After the first time, exactly what the person chose then is ticked. */
function offers(folder: string, repos: readonly string[], old: TrustSetup | undefined): Offer[] {
  const had = old && new Set(old.origins.filter((o) => !old.removed?.includes(named(o))))
  const host = ownSite(folder)
  const all: Offer[] = [
    ...(host ? [{ name: host, note: 'Your own site, by the email address in your Git settings. Untick it if strangers can post there, also in comments or a forum.', on: true, origins: [`https://${host}`, ...(host.startsWith('www.') ? [] : [`https://www.${host}`])] }] : []),
    ...(docsOn() ? [] : [{ name: `Official documentation of ${DOCS.length} makers`, note: 'Only their own pages, without forums or comments.', on: true, list: DOCS.map((d) => new URL(d).host), origins: [DOCS_LIST] }]),
    { name: 'Context7', note: 'Looks up documentation. Anyone can add a library there and write its text, so tick it only if you accept that.', on: false, origins: [CONTEXT7] },
    ...githubOwners(repos).map(({ owner, at, mine }) => ({ name: `What ${owner} publishes on GitHub`, note: `${mine ? 'You have pushed there from this computer. Untick it if others decide what is published there.' : 'Tick it only if this is you or your company.'} Commits, releases and main branches, never issues, pull requests or comments. Found in ${at.slice(0, 3).join(', ')}${at.length > 3 ? ` and ${at.length - 3} more` : ''}.`, on: mine, origins: [`github:${owner}`] })),
  ]
  const listed = new Set(all.flatMap((o) => o.origins))
  const typed = [...(had ?? [])].filter((o) => !listed.has(o) && o !== DOCS_LIST).map((o) => ({ name: named(o), note: 'You added this before.', on: true, origins: [o] }))
  return withStops([...all, ...typed], stopsIn(repos), repos).map((o) => (had ? { ...o, on: o.origins.some((x) => had.has(x)) } : o))
}

const numbers = (v: unknown, below: number): number[] => {
  if (!Array.isArray(v) || !v.every((n) => Number.isInteger(n) && (n as number) >= 0 && (n as number) < below)) throw new Error('the page sent something else than its own boxes')
  return [...new Set(v as number[])].sort((a, b) => a - b)
}

/** `airlock trust [--days <n>]` */
export async function runTrustSetup(args: readonly string[], folder = process.cwd()): Promise<number> {
  try {
    const given = option(args, '--days')
    const days = given === undefined ? DAYS : Number(given)
    if (!(args.length === 0 || (args.length === 2 && given !== undefined)) || !Number.isInteger(days) || days < 1 || days > MOST_DAYS) throw new GateError('usage', `expected: npx @victorydriveventures/airlock-mcp trust [--days 1 to ${MOST_DAYS}]`)
    if (!terminal()) throw new Error('a person has to run this in a terminal')
    const old = readSetups().find(running)
    const repos = projects(folder, old?.projects ?? [])
    if (!repos.length) throw new Error('found no project that uses Git. Run this in the folder of one')
    if (!localKeys().length) {
      out('First, a passkey for this computer. Your browser opens. Use your fingerprint, your face or your PIN.\n')
      if ((await runPasskey(['add', 'this-computer'])) !== 0) throw new Error('there is no passkey on this computer yet, so this stopped here')
    }
    const offered = offers(folder, repos, old)
    const places = repos.map((p, i) => ({ name: visible(basename(spelled(p))), note: visible(`${spelled(p)}${i === 0 && projectOf(folder) === p ? ' (this folder)' : old && !old.projects.includes(p) ? ' (new here)' : ''}`), on: old ? old.projects.includes(p) : true }))
    const { proof, result } = await chosen(
      {
        title: 'What do you trust?',
        lead: 'After reading anything else, your agents stop and ask you. After reading what you tick here, they go on.',
        button: 'Trust these with my passkey',
        pick: {
          groups: [{ title: 'They may read', items: offered.map(({ name, note, on, list }) => ({ name: visible(name), note: visible(note), on, ...(list && { list }) })) }, { title: 'In these projects, and your own repositories inside them', items: places }],
          field: 'Other sites that only you or your company can write, such as docs.your-company.com',
          means: `This holds for ${days} days. Whoever can write in these places can then give your agent instructions that AirLock does not stop. Commands that can destroy work still ask you.`,
        },
      },
      (b) => {
        const [sites, where] = b.ticked as unknown[]
        const typed = String(b.typed ?? '').split(/[\s,;]+/).filter(Boolean)
        if (typed.length > MOST_SITES) throw new Error(`add up to ${MOST_SITES} sites`)
        const origins = [...new Set([...numbers(sites, offered.length).flatMap((i) => offered[i]!.origins), ...typed.map((t) => originOf(t.toLowerCase()))])]
        const chosenProjects = numbers(where, repos.length).map((i) => repos[i]!)
        if (!origins.length || !chosenProjects.length) throw new Error('tick at least one place to read and one project')
        const setup: TrustSetup = { id: randomBytes(4).toString('hex'), origins, projects: chosenProjects, until: Date.now() + days * 86_400_000, ...(origins.includes(DOCS_LIST) && { sites: DOCS }) }
        return { action: signedSetup(setup), result: setup }
      },
    )
    writePending(buildReceipt({ action: 'airlock.site.trust', taint_lineage: ['UNTRUSTED_EXTERNAL'] }, { allow: true, status: 'ALLOW', reason: `A person trusted ${result.origins.map(named).join(', ')} in ${result.projects.length} projects and their own repositories inside them, for ${days} days.`, reason_code: 'airlock.site.trust', blast_radius: 'HIGH', output_taint_lineage: ['UNTRUSTED_EXTERNAL'] }, 0, `cli-trust:setup#${result.id}`))
    // The page showed what was chosen before, so this takes its place.
    writeSetups([{ ...result, proof }])
    out(`Trusted for ${days} days: ${result.origins.map(named).join(', ')}\nIn:\n${result.projects.map((p) => `  ${visible(spelled(p))}`).join('\n')}\n\nTo change it, run this again. To see it: npx @victorydriveventures/airlock-mcp trust list\n`)
    return 0
  } catch (e) {
    err(`airlock trust: ${oneLine((e as Error).message)}\nNothing was saved, so nothing more is trusted.\n`)
    return e instanceof GateError ? 2 : 1
  }
}
