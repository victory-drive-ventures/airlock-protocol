// SPDX-License-Identifier: Apache-2.0
// The first half of `airlock phone setup`: a private HTTPS address from Tailscale, for the page that this computer serves. It asks
// before it turns the address on, changes nothing that Tailscale already serves, and never makes anything public.
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { program } from './git'
import { out } from './io'
import { drawn } from './qr'

/** The person and Tailscale. An object, so that a test can take their place. */
export const world = {
  async ask(question: string): Promise<string> {
    const io = createInterface({ input: process.stdin, output: process.stdout })
    const answer = await io.question(question)
    io.close()
    return answer.trim().toLowerCase()
  },
  wait: (ms: number): Promise<void> => new Promise((ok) => setTimeout(ok, ms)),
  /** Tailscale's own command, or undefined when it is not installed. */
  find(): string | undefined {
    try {
      return program('tailscale')
    } catch {
      const usual = process.platform === 'win32' ? join(process.env.ProgramFiles ?? 'C:\\Program Files', 'Tailscale', 'tailscale.exe') : process.platform === 'darwin' ? '/Applications/Tailscale.app/Contents/MacOS/Tailscale' : undefined
      return usual && existsSync(usual) ? usual : undefined
    }
  },
  /** With `show`, the person sees what Tailscale says: the first time, that is a link to turn on HTTPS. */
  run(file: string, args: readonly string[], show = false): { status: number | null; stdout: string } {
    const r = spawnSync(file, args, { encoding: 'utf8', windowsHide: true, stdio: ['ignore', show ? 'inherit' : 'pipe', show ? 'inherit' : 'pipe'], timeout: show ? 300_000 : 20_000, env: { ...process.env, TAILSCALE_BE_CLI: '1' } })
    return { status: r.status, stdout: r.stdout ?? '' }
  },
}

interface Status {
  BackendState?: string
  Self?: { DNSName?: string }
  Peer?: Record<string, { OS?: string; Online?: boolean }> | null
}
interface Served {
  TCP?: Record<string, unknown>
  Web?: Record<string, { Handlers?: Record<string, { Proxy?: string }> }>
  AllowFunnel?: Record<string, boolean>
}

function read<T>(file: string, args: readonly string[]): T | undefined {
  const r = world.run(file, args)
  try {
    return JSON.parse(r.stdout || '{}') as T
  } catch {
    return
  }
}

const EVERY_MS = 2000
export const TICK = '\u2713'
/** Says what to do, and goes on by itself when the person has done it. */
async function until<T>(look: () => T | string): Promise<T> {
  for (let said = ''; ; await world.wait(EVERY_MS)) {
    const r = look()
    if (typeof r !== 'string') return r
    if (r !== said) out(`${r}\nThis goes on by itself when you have done that.\n`)
    said = r
  }
}

const TURN_ON = 'tailscale serve --bg'
export const TURN_OFF = 'tailscale serve --https=443 off'

/** What stands in the way of this address, or whether it is on already. */
export function addressState(served: Served, host: string, port: number): 'on' | 'free' | 'public' | 'taken' {
  const name = `${host}:443`
  if (served.AllowFunnel?.[name]) return 'public'
  const handlers = served.Web?.[name]?.Handlers
  if (!handlers && served.TCP?.['443'] === undefined) return 'free'
  const paths = Object.entries(handlers ?? {})
  return paths.length === 1 && paths[0]![0] === '/' && [`http://127.0.0.1:${port}`, `http://localhost:${port}`].includes(paths[0]![1].Proxy ?? '') ? 'on' : 'taken'
}

export interface Found { ok: boolean; what: string; fix?: string }
/** What is right and what is not between this computer and the phone, in the order in which a person would solve it. */
export function lookAround(address: string | undefined, port: number): Found[] {
  const good = (what: string): Found => ({ ok: true, what }), bad = (what: string, fix: string): Found => ({ ok: false, what, fix })
  const host = address && new URL(address).hostname
  if (host && !host.endsWith('.ts.net')) return [good(`Your address is ${address}. AirLock did not set it up, so it cannot look at it more closely.`)]
  const file = world.find()
  if (!file) return [bad('Tailscale is not installed on this computer.', 'Install it from https://tailscale.com/download and sign in.')]
  const status = read<Status>(file, ['status', '--json'])
  if (status?.BackendState !== 'Running') {
    const now = status?.BackendState
    return [now === 'NeedsLogin' ? bad('Tailscale is signed out on this computer.', 'Open Tailscale here and sign in.') : now === 'Stopped' ? bad('Tailscale is turned off on this computer.', 'Open Tailscale here and press Connect.') : bad('Tailscale does not run on this computer.', 'Open Tailscale here, sign in and connect.')]
  }
  const found = [good('Tailscale is connected on this computer.')]
  const self = status.Self?.DNSName?.replace(/\.$/, '')
  if (host && self !== host) found.push(bad(`This computer is now called ${self || 'nothing'} in Tailscale, and your phone was paired with ${host}.`, `Give it its old name at https://login.tailscale.com/admin/machines, or remove the phone and pair it again.`))
  const phones = Object.values(status.Peer ?? {}).filter((p) => /^(?:ios|android)$/i.test(p.OS ?? ''))
  if (!phones.length) found.push(bad('Your phone is not in your Tailscale network.', 'Install the Tailscale app on the phone and sign in with the same account as here.'))
  else if (!phones.some((p) => p.Online)) found.push(bad('Tailscale is turned off on your phone, or the phone has no internet.', 'Open the Tailscale app on the phone and turn it on.'))
  else found.push(good('Tailscale is connected on your phone.'))
  const served = self ? read<Served>(file, ['serve', 'status', '--json']) : undefined
  const state = served && addressState(served, self!, port)
  if (state === 'on') found.push(good(`Your private address is on: https://${self}`))
  else if (state === 'public') found.push(bad('Tailscale Funnel makes your address public, and this page should not be.', `Turn Funnel off: tailscale funnel --https=443 off`))
  else if (state === 'taken') found.push(bad('Tailscale serves something else at your address.', `If you no longer need that: ${TURN_OFF}. Then: ${TURN_ON} ${port}`))
  else found.push(bad('Your private address is off.', `Turn it on: ${TURN_ON} ${port}`))
  return found
}

/** Leads the person to a private address that ends at `port` on this computer, and returns it. */
export async function privateAddress(port: number): Promise<string> {
  out('\n2 of 4. Tailscale on this computer\n')
  const ready = await until(() => {
    const file = world.find()
    if (!file) return 'Install it from https://tailscale.com/download and sign in. It gives your devices a private network of their own. It is a separate product, and free for personal use.'
    const status = read<Status>(file, ['status', '--json'])
    const host = status?.Self?.DNSName?.replace(/\.$/, '')
    if (status?.BackendState !== 'Running') return 'Open Tailscale, sign in and connect.'
    if (!host) return 'Tailscale gives this computer no name. Turn on MagicDNS at https://login.tailscale.com/admin/dns'
    return { file, host }
  })
  out(`${TICK} Connected.\n\n3 of 4. Tailscale on your phone\n`)
  await until(() => {
    const phones = Object.values(read<Status>(ready.file, ['status', '--json'])?.Peer ?? {}).filter((p) => /^(?:ios|android)$/i.test(p.OS ?? ''))
    if (!phones.length) return `Scan this with your phone's camera to get the app. Then sign in there with the same account as here.\n\n${drawn('https://tailscale.com/download')}`
    if (!phones.some((p) => p.Online)) return 'Open the Tailscale app on your phone and turn it on.'
    return { connected: true }
  })
  out(`${TICK} Connected.\n`)

  const state = (): ReturnType<typeof addressState> => {
    const served = read<Served>(ready.file, ['serve', 'status', '--json'])
    if (!served) throw new Error('Tailscale does not say what it serves. Is it up to date?')
    return addressState(served, ready.host, port)
  }
  const now = state()
  if (now === 'public') throw new Error(`Tailscale Funnel makes https://${ready.host} public, and this page should not be. Turn Funnel off first`)
  if (now === 'taken') throw new Error(`Tailscale already serves something else at https://${ready.host}, and this does not touch it. If you no longer need that: ${TURN_OFF}. Or use an address of your own with phone add`)
  if (now === 'free') {
    out(`\nNext, AirLock turns on https://${ready.host}\nOnly devices in your Tailscale network can open it. If you share that network with other people, they can reach the sign-in page, but no request.\nIt runs this for you: ${TURN_ON} ${port}\n`)
    if (!/^(?:|y|yes)$/.test(await world.ask('Press Enter to turn it on, or type no: '))) throw new Error('not turned on. Nothing was changed')
    const r = world.run(ready.file, ['serve', '--bg', String(port)], true)
    if (r.status !== 0 || state() !== 'on') throw new Error('Tailscale did not turn the address on. What it says above tells you why. Then run this again')
  }
  out(`${TICK} Your private address is on. To turn it off for good: ${TURN_OFF}\n`)
  return `https://${ready.host}`
}
