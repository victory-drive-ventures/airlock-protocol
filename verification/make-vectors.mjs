#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Makes the examples in vectors/ with a real AirLock: node verification/make-vectors.mjs <path to airlock-mcp/dist/index.js>
// Every run gives other keys, times and hashes. The private keys are never written into vectors/.
import { execFileSync, spawnSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const entry = resolve(process.argv[2] ?? '')
const out = join(dirname(fileURLToPath(import.meta.url)), 'vectors')
const root = mkdtempSync(join(tmpdir(), 'airlock-vectors-'))
const repo = join(root, 'repo'), state = join(root, 'state')
const who = { GIT_AUTHOR_NAME: 'Example', GIT_AUTHOR_EMAIL: 'example@example.com', GIT_COMMITTER_NAME: 'Example', GIT_COMMITTER_EMAIL: 'example@example.com', GIT_CONFIG_GLOBAL: join(root, 'none'), GIT_CONFIG_NOSYSTEM: '1' }
const env = { ...process.env, ...who, AIRLOCK_STATE_DIR: state, AIRLOCK_TOOL_MAP: '', AIRLOCK_PASSKEY_PORT: '' }
const airlock = (args, input = '', codes = [0]) => {
  const r = spawnSync(process.execPath, [entry, ...args], { cwd: repo, env, input, encoding: 'utf8' })
  if (!codes.includes(r.status)) throw new Error(`airlock ${args.join(' ')}: ${r.status} ${r.stderr}`)
  return r.stdout
}
const git = (...args) => execFileSync('git', args, { cwd: repo, env, encoding: 'utf8' })
let n = 0
const call = (tool_name, tool_input, codes) => airlock(['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 'example', hook_event_name: 'PreToolUse', tool_use_id: `call-${++n}`, tool_name, tool_input, cwd: repo }), codes)
try {
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'app.js'), 'console.log(1)\n')
  git('add', '.')
  git('commit', '-q', '-m', 'Start')
  git('switch', '-q', '-c', 'work')
  call('Read', { file_path: 'app.js' })
  call('WebFetch', { url: 'https://docs.example.com/guide', prompt: 'read' })
  // After the web page, a command is refused.
  call('Bash', { command: 'echo done > notes.txt' }, [2])
  airlock(['receipt', 'seal', '--ledger', 'opfs'])
  call('Read', { file_path: 'app.js' })
  writeFileSync(join(repo, 'app.js'), 'console.log(2)\n')
  git('commit', '-q', '-a', '-m', 'Add a change')
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  writeFileSync(join(root, 'key.pem'), pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
  airlock(['commit', 'sign', '--base', 'main', '--in-toto', '--key', join(root, 'key.pem')])
  const sha = git('rev-parse', 'HEAD').trim()
  rmSync(out, { recursive: true, force: true })
  mkdirSync(join(out, 'keys'), { recursive: true })
  for (const f of ['airlock-ledger.ndjson', 'airlock-seals.ndjson']) cpSync(join(state, 'ledger', f), join(out, f))
  cpSync(join(state, '.well-known', 'airlock', 'keys'), join(out, 'keys'), { recursive: true })
  writeFileSync(join(out, 'commit.sigstore.json'), git('notes', `--ref=refs/notes/airlock/${sha}`, 'show', sha))
  writeFileSync(join(out, 'commit.pub'), pair.publicKey.export({ type: 'spki', format: 'pem' }))
  writeFileSync(join(out, 'commit.txt'), git('cat-file', 'commit', sha))
} finally {
  rmSync(root, { recursive: true, force: true })
}
