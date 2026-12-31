// SPDX-License-Identifier: Apache-2.0
// Which sites a person could trust, learned from what stopped their projects. It only suggests: nothing is trusted without their passkey,
// a site where strangers write is never named, and a no is remembered. What it knows are names of sites, from this computer's own record.
import { createHash, randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { buildReceipt } from '../../../src/wire/index'
import { visible } from './pin'
import { DAYS, mayTrust, named, OWNER, place, projectsAround, trustNow, type Held } from './sites'
import { allStops, saved, SPAN_DAYS, type Stop } from './stops'
import { readSites, stateDir, writeNew, writePending, writeSites, type SiteTrust } from './state'

/** How often a site has to be the only reason for a stop before it is named. */
export const FEWEST_STOPS = 3
const MOST = 8
const DAY = 86_400_000
/** Trust that ends within this many days is offered again, when it was used in the last weeks. */
const SOON = 7
const RECENT = 14

const NO = 'trust-declined.json', USED = 'trust-used.json'
const read = (file: string): Record<string, number> => {
  try {
    const d = JSON.parse(readFileSync(join(stateDir(), file), 'utf8')) as unknown
    return d !== null && typeof d === 'object' && !Array.isArray(d) ? (d as Record<string, number>) : {}
  } catch {
    return {}
  }
}
const key = (origin: string, project: string): string => `${origin} ${project}`
const note = (file: string, keys: readonly string[]): void => {
  const all = Object.entries({ ...read(file), ...Object.fromEntries(keys.map((k) => [k, Date.now()])) })
  writeNew(stateDir(), file, JSON.stringify(Object.fromEntries(all.sort((a, b) => b[1] - a[1]).slice(0, 500)), null, 2) + '\n')
}

/** A person said no to a site in these projects, or took its trust away. */
export const decline = (origin: string, projects: readonly string[]): void => note(NO, projects.map((p) => key(origin, p)))
export const declined = (origin: string, project: string): boolean => Object.hasOwn(read(NO), key(origin, project))
/** A session read something that a person trusts. Written once a day at most, and never part of a decision. */
export function noteUse(projects: readonly string[], origins: readonly string[]): void {
  try {
    if (!origins.length) return
    const had = read(USED), fresh = origins.flatMap((o) => projects.map((p) => key(o, p))).filter((k) => !(Date.now() - (had[k] ?? 0) < DAY))
    if (fresh.length) note(USED, fresh)
  } catch {
    /* The call goes on without it. */
  }
}

/** A source as trust names it. Undefined for what a person could not trust in a whole project, or only after reading more about it. */
export const originFor = (source: string): string | undefined => {
  const origin = source.replace(/^github /, 'github:')
  return mayTrust(source) || OWNER.test(origin) ? origin : undefined
}
export interface Suggestion {
  /** Stands for exactly this site in this project, and for the trust that it would extend. */
  readonly id: string
  readonly origin: string
  readonly project: string
  readonly stops: number
  /** For trust that ends soon: when. */
  readonly ends?: number
}
const id = (...parts: readonly unknown[]): string => createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 16)
const inside = (h: Held, project: string): boolean => h.project === project || (h.inside && basename(project) === '.git' && projectsAround(dirname(project)).includes(h.project))

export async function suggestions(now?: readonly Held[], stops: readonly Stop[] = allStops()): Promise<Suggestion[]> {
  const held = now ?? (await trustNow()), no = read(NO), used = read(USED)
  const found: Suggestion[] = []
  const by = new Map<string, Stop[]>()
  for (const s of stops) by.set(s.project, [...(by.get(s.project) ?? []), s])
  for (const [project, mine] of by) {
    if (!existsSync(project)) continue
    for (const source of new Set(mine.flatMap((s) => (s.sources.length === 1 ? s.sources : [])))) {
      const origin = originFor(source), n = saved(mine, [source])
      if (origin === undefined || n < FEWEST_STOPS || Object.hasOwn(no, key(origin, project)) || held.some((h) => h.origin === origin && inside(h, project))) continue
      found.push({ id: id(origin, project), origin, project, stops: n })
    }
  }
  const last = new Map<string, Held>()
  for (const h of held) if ((last.get(key(h.origin, h.project))?.until ?? 0) < h.until) last.set(key(h.origin, h.project), h)
  for (const [k, { origin, project, until }] of last) {
    if (until - Date.now() > SOON * DAY || Date.now() - (used[k] ?? 0) > RECENT * DAY || Object.hasOwn(no, k) || originFor(origin.replace(/^github:/, 'github ')) === undefined) continue
    found.push({ id: id(origin, project, until), origin, project, stops: 0, ends: until })
  }
  return found.sort((a, b) => Number(b.ends !== undefined) - Number(a.ends !== undefined) || b.stops - a.stops).slice(0, MOST)
}

export const siteName = (origin: string): string => (OWNER.test(origin) ? `What ${origin.slice(7)} publishes on GitHub` : named(origin))
export const projectName = (project: string): string => visible(basename(place(project)))
export const whyNow = (s: Suggestion): string =>
  s.ends === undefined ? `It stopped this project ${s.stops} times in the last ${SPAN_DAYS} days.` : `You trust it now, and your agents use it. That ends on ${new Date(s.ends).toISOString().slice(0, 10)}.`

/** What a phone signs: one site in one project, for the usual time. */
export const fromPhone = (s: Suggestion): SiteTrust => ({ id: randomBytes(4).toString('hex'), origin: s.origin, project: s.project, until: Date.now() + DAYS * DAY, inside: true, phone: true })
export function keepSite(site: SiteTrust): void {
  writePending(buildReceipt({ action: 'airlock.site.trust', taint_lineage: ['UNTRUSTED_EXTERNAL'] }, { allow: true, status: 'ALLOW', reason: `A person trusted ${named(site.origin)} in one project and their own repositories inside it, for ${DAYS} days, from their phone.`, reason_code: 'airlock.site.trust', blast_radius: 'HIGH', output_taint_lineage: ['UNTRUSTED_EXTERNAL'] }, 0, `cli-trust:site#${site.id}`))
  writeSites([...readSites().filter((s) => Date.now() < s.until && !(s.origin === site.origin && s.project === site.project)), site])
}
