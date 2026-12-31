// SPDX-License-Identifier: Apache-2.0
// Which sources stopped which project, so that a person can see what trusting one would have saved. It only explains: nothing here is
// ever part of a decision. It holds names of sites and services, never an address, a command or anything that was read.
import { appendFileSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { projectOf, projectsAround } from './sites'
import { stateDir, writeNew } from './state'
import { declined, FEWEST_STOPS, originFor } from './suggest'

const FILE = 'stops.ndjson'
const MOST_BYTES = 256 * 1024
const DAY = 86_400_000
/** What the pages and hints look back on. */
export const SPAN_DAYS = 30

export interface Stop {
  readonly at: number
  readonly project: string
  readonly sources: readonly string[]
}

export function noteStop(folder: unknown, sources: readonly string[]): void {
  try {
    const project = projectOf(folder)
    if (project === undefined || !sources.length) return
    const file = join(stateDir(), FILE)
    mkdirSync(stateDir(), { recursive: true })
    appendFileSync(file, JSON.stringify({ at: Date.now(), project, sources: sources.slice(0, 20) } satisfies Stop) + '\n', { mode: 0o600 })
    if (statSync(file).size > MOST_BYTES) {
      const text = readFileSync(file, 'utf8')
      writeNew(stateDir(), FILE, text.slice(text.indexOf('\n', text.length - MOST_BYTES / 2) + 1))
    }
  } catch {
    /* The refusal stands without it. */
  }
}

/** The stops of the last days, in every project. */
export function allStops(days = SPAN_DAYS): Stop[] {
  let text = ''
  try {
    text = readFileSync(join(stateDir(), FILE), 'utf8')
  } catch {
    return []
  }
  return text.split('\n').flatMap((line) => {
    try {
      const s = JSON.parse(line) as Stop
      return typeof s.project === 'string' && typeof s.at === 'number' && Array.isArray(s.sources) && s.sources.length && s.sources.every((x) => typeof x === 'string') && Date.now() - s.at < days * DAY ? [s] : []
    } catch {
      return []
    }
  })
}
/** The stops of these projects, and of the repositories inside them that share their trust. */
export function stopsIn(projects: readonly string[], days = SPAN_DAYS): Stop[] {
  const known = new Map<string, boolean>()
  return allStops(days).filter(({ project: p }) => {
    if (!known.has(p)) known.set(p, projects.includes(p) || projectsAround(dirname(p)).some((a) => projects.includes(a)))
    return known.get(p)!
  })
}
/** How many of them would not have happened with trust in these sources. One with another source as well would have. */
export const saved = (stops: readonly Stop[], sources: readonly string[]): number => stops.filter((s) => s.sources.every((x) => sources.includes(x))).length

/** Told beside a refusal, when what stops this project again and again could be trusted for a while. */
export function often(folder: unknown, sources: readonly string[], mayTrust: (source: string) => boolean): string | undefined {
  const project = projectOf(folder)
  if (project === undefined || !sources.length || !sources.every(mayTrust)) return
  if (sources.every((s) => declined(originFor(s) ?? s, project))) return
  const n = saved(stopsIn([project], 7), sources)
  return n < FEWEST_STOPS ? undefined : `This has stopped the project ${n} times in the last 7 days. If no stranger can write there, a person can trust it in this project for 30 days, with one passkey signature: npx @victorydriveventures/airlock-mcp trust, or on their phone, under Sites you trust`
}
