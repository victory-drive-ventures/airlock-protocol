#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// `airlock-mcp receipts`: puts a snapshot of the ledger in a copy of the receipt viewer and opens it.
//   --watch      keeps that page up to date until you stop the command
//   --daily      shows the last 24 hours, and opens nothing when there was no activity: made for a morning schedule
//                (0.1.4 called it --daybreak, which still works; Daybreak is the human approval gate, not this)
//   --every-morning [HH:MM | off]   has this computer run --daily each day (morning.mjs)
//   --no-open    writes the page only
// It needs only Node, sends nothing and starts no server. It judges nothing either: the page checks the chain,
// the seals and the signatures itself, so a damaged ledger still opens and says so.
import { spawn } from 'node:child_process'
import { mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const state = process.env.AIRLOCK_STATE_DIR?.trim() || join(homedir(), '.airlock')
const missing = (e, value) => {
  if (e.code === 'ENOENT') return value
  throw e
}
const read = (...path) => { try { return readFileSync(join(state, ...path), 'utf8') } catch (e) { return missing(e, '') } }
const list = (...path) => { try { return readdirSync(join(state, ...path)) } catch (e) { return missing(e, []) } }

const EVERY = 5000
const DAY = 864e5

/** Writes the page and returns its path, or null when there is nothing to show. */
function snapshot(name, extra, since = 0) {
  // Seals first: if an agent seals while this reads, the newest receipts look unsealed, never changed.
  const seals = read('ledger', 'airlock-seals.ndjson')
  const ledger = read('ledger', 'airlock-ledger.ndjson')
  if (!ledger && !seals) return null
  // A line that cannot be read counts as recent, so damage is shown and never skipped.
  const recent = (line) => { try { return !(JSON.parse(line).time < since) } catch { return true } }
  if (since && ledger && !ledger.split('\n').some((l) => l && recent(l))) return null
  const waiting = list('pending').filter((f) => f.endsWith('.json')).length
  const keys = Object.fromEntries(list('.well-known', 'airlock', 'keys').filter((f) => /^[\w-]{43}\.jwk$/.test(f)).map((f) => [f, read('.well-known', 'airlock', 'keys', f)]))
  const backup = (() => { try { const { at, problem } = JSON.parse(read('backup.json')); return { at, problem } } catch { return undefined } })()
  // Escaping "<" keeps ledger text from ending the data block, so it can never become markup or script.
  const data = JSON.stringify({ at: Date.now(), waiting, ledger, seals, keys, backup, ...extra }).replaceAll('<', '\\u003c')
  const page = readFileSync(new URL('./receipts.html', import.meta.url), 'utf8').split('<!--SNAPSHOT-->')
  if (page.length !== 2) throw new Error('the viewer page is damaged; install AirLock again')
  const dir = join(state, 'view')
  const file = join(dir, name)
  const tmp = `${file}.${process.pid}.tmp`
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  try {
    writeFileSync(tmp, page.join(`<script type="application/json" id="snapshot">${data}</script>`), { mode: 0o600 })
    renameSync(tmp, file)
  } finally {
    rmSync(tmp, { force: true })
  }
  return file
}

function show(file) {
  const url = pathToFileURL(file).href
  const [command, ...rest] = process.platform === 'win32' ? ['rundll32.exe', 'url.dll,FileProtocolHandler', url] : [process.platform === 'darwin' ? 'open' : 'xdg-open', url]
  spawn(command, rest, { detached: true, stdio: 'ignore' }).on('error', () => console.error('Could not start your browser. Open the file above yourself.')).unref()
}

function watch(open) {
  let shown = false
  let failed = 0
  const update = () => {
    try {
      const file = snapshot('receipts.html', { live: true })
      failed = 0
      if (!file || shown) return
      shown = true
      console.log(`Your receipts, live: ${file}\nKeep this window open. Press Ctrl+C to stop.`)
      if (open) show(file)
    } catch (e) {
      // Windows can refuse to replace a file that is being read. The next round tries again.
      if (++failed >= 5) throw e
    }
  }
  const stop = () => {
    try { snapshot('receipts.html', {}) } catch { /* the page notices by itself that updates stopped */ }
    process.exit(0)
  }
  process.on('SIGINT', stop).on('SIGTERM', stop)
  update()
  if (!shown) console.log('No receipts yet. The page opens when an agent finishes its first turn. Press Ctrl+C to stop.')
  setInterval(update, EVERY)
}

async function main(given) {
  if (given[0] === '--every-morning' && given.length <= 2) return (await import('./morning.mjs')).everyMorning(given[1])
  const args = given.map((a) => (a === '--daybreak' ? '--daily' : a))
  const has = (flag) => args.includes(flag)
  if (args.some((a) => !['--watch', '--daily', '--no-open'].includes(a)) || new Set(args).size !== args.length || (has('--watch') && has('--daily'))) {
    console.error('usage: airlock-mcp receipts [--watch | --daily] [--no-open]\n       airlock-mcp receipts --every-morning [HH:MM | off]')
    return 2
  }
  if (has('--watch')) return watch(!has('--no-open'))
  const file = has('--daily') ? snapshot('daily.html', { days: 1 }, Date.now() - DAY) : snapshot('receipts.html', {})
  if (!file) {
    const waiting = list('pending').some((f) => f.endsWith('.json'))
    console.log(has('--daily') ? 'No agent activity in the last 24 hours.' : `No receipts yet. AirLock adds them when ${waiting ? 'the agent' : 'a connected agent'} finishes its turn.`)
    return 0
  }
  console.log(`Your receipts: ${file}\nThis page is a snapshot and stays on this computer. Run the command again for newer receipts.`)
  if (!has('--no-open')) show(file)
  return 0
}

try {
  process.exitCode = await main(process.argv.slice(3))
} catch (e) {
  console.error(`airlock-mcp receipts: ${e.message}`)
  process.exitCode = 1
}
