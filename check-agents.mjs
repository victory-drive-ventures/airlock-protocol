#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Runs the real Claude Code, Codex and Copilot command-line tools with the published AirLock package, and checks that
// AirLock is enforced in each: a shell command runs, the agent reads the web, and the same kind of command is refused.
//   node check-agents.mjs [package.tgz]     (macOS or Linux, Node 22 or later)
// It also hides Node.js from the hook, as on a computer where it is missing, and checks that commands are refused.
// No account or key is used: a stand-in model on 127.0.0.1 asks for a fixed list of tool calls. Everything is
// installed in a temporary folder, and every agent gets its own temporary home folder.
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

const { version: AIRLOCK } = createRequire(import.meta.url)('./check-version.cjs')
const PACKAGE = process.argv[2] ? `file:${resolve(process.argv[2])}` : AIRLOCK
/** Sessions can send each other messages since 0.1.17. */
const MESSAGES = Number(AIRLOCK.split('-')[0].split('.')[2]) >= 17 || !AIRLOCK.startsWith('0.1.')
const VERSIONS = { '@anthropic-ai/claude-code': '2.1.357', '@openai/codex': '0.180.0', '@github/copilot': '1.0.129' }

const root = mkdtempSync(join(realpathSync(tmpdir()), 'airlock-agents-'))
const results = []
const unsupported = []
const check = (agent, what, ok, detail = '') => results.push({ agent, what, ok, detail: String(detail) })

/** Runs a program to its end and never throws: callers judge the exit code and the text. */
const run = (command, args, { cwd, env, timeout = 90_000 }) =>
  new Promise((done) => {
    const p = spawn(command, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], timeout })
    let text = ''
    for (const s of [p.stdout, p.stderr]) s.on('data', (d) => (text += d))
    p.on('error', (e) => done({ code: -1, text: `${e}` }))
    p.on('close', (code, signal) => done({ code: code ?? signal, text }))
  })

/** Turn n of the conversation asks for step n. After the last step the model says it is done. */
function standIn(steps) {
  const seen = { outputs: [] }
  const server = http.createServer((q, r) => {
    let body = ''
    q.on('data', (d) => (body += d)).on('end', () => {
      if (q.url === '/page') return r.setHeader('content-type', 'text/plain').end('hello')
      if (q.method === 'GET') return r.setHeader('content-type', 'application/json').end('{"object":"list","data":[],"models":[]}')
      if (q.url.includes('count_tokens')) return r.setHeader('content-type', 'application/json').end('{"input_tokens":1}')
      let j
      try {
        j = JSON.parse(body)
      } catch {
        return r.writeHead(400).end()
      }
      const anthropic = q.url.startsWith('/v1/messages')
      const history = j.input ?? j.messages ?? []
      const outputs = anthropic
        ? history.flatMap((m) => (Array.isArray(m.content) ? m.content : [])).filter((c) => c.type === 'tool_result').map((c) => JSON.stringify(c.content))
        : (Array.isArray(history) ? history : []).filter((m) => /_output$/.test(m.type ?? '') || m.role === 'tool').map((m) => JSON.stringify(m.output ?? m.content))
      if (outputs.length > seen.outputs.length) seen.outputs = outputs
      // Agents also ask for things like a session title, without tools. Those are not turns.
      const step = j.tools?.length ? steps(server.address().port)[outputs.length] : undefined
      const id = `call_${outputs.length}`
      const event = (type, o) => r.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...o })}\n\n`)

      if (anthropic) {
        const block = step ? { type: 'tool_use', id: `toolu_${outputs.length}`, name: step.name, input: step.args } : { type: 'text', text: 'done' }
        const message = { id: 'msg_1', type: 'message', role: 'assistant', model: j.model, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } }
        const stop_reason = step ? 'tool_use' : 'end_turn'
        if (!j.stream) return r.setHeader('content-type', 'application/json').end(JSON.stringify({ ...message, content: [block], stop_reason }))
        r.writeHead(200, { 'content-type': 'text/event-stream' })
        event('message_start', { message: { ...message, content: [], stop_reason: null } })
        event('content_block_start', { index: 0, content_block: step ? { ...block, input: {} } : { type: 'text', text: '' } })
        event('content_block_delta', { index: 0, delta: step ? { type: 'input_json_delta', partial_json: JSON.stringify(step.args) } : { type: 'text_delta', text: 'done' } })
        event('content_block_stop', { index: 0 })
        event('message_delta', { delta: { stop_reason, stop_sequence: null }, usage: { output_tokens: 1 } })
        event('message_stop', {})
        return r.end()
      }
      r.writeHead(200, { 'content-type': 'text/event-stream' })
      const args = step && JSON.stringify(step.args)
      if (q.url.includes('/responses')) {
        const item = step
          ? { type: 'function_call', id: `fc_${id}`, call_id: id, name: step.name, arguments: args, status: 'completed', ...(step.namespace && { namespace: step.namespace }) }
          : { type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'done', annotations: [] }] }
        event('response.created', { response: { id: 'resp_1', object: 'response', status: 'in_progress', output: [] } })
        event('response.output_item.added', { output_index: 0, item })
        event('response.output_item.done', { output_index: 0, item })
        event('response.completed', { response: { id: 'resp_1', object: 'response', status: 'completed', output: [item], usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } } })
        return r.end()
      }
      const chunk = (delta, finish_reason = null) => r.write(`data: ${JSON.stringify({ id: 'c1', object: 'chat.completion.chunk', created: 1, model: 'mock-model', choices: [{ index: 0, delta, finish_reason }] })}\n\n`)
      chunk(step ? { role: 'assistant', content: null, tool_calls: [{ index: 0, id, type: 'function', function: { name: step.name, arguments: args } }] } : { role: 'assistant', content: 'done' })
      chunk({}, step ? 'tool_calls' : 'stop')
      r.end('data: [DONE]\n\n')
    })
  })
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => ok({ server, seen, port: server.address().port })))
}

const AGENTS = {
  'claude-code': {
    cli: 'claude',
    shell: (command) => ({ name: 'Bash', args: { command, description: 'test' } }),
    // No such site exists. The hook runs before the read is tried, and trying is enough to lock the shell. Since 0.1.17, pages of this computer do not lock it.
    web: () => ({ name: 'WebFetch', args: { url: 'https://airlock-test.invalid/page', prompt: 'x' } }),
    env: (port) => ({ ANTHROPIC_BASE_URL: `http://127.0.0.1:${port}`, ANTHROPIC_API_KEY: 'none', DISABLE_AUTOUPDATER: '1', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1' }),
    args: ['-p', 'go', '--allowedTools', 'Bash', 'WebFetch'],
  },
  codex: {
    cli: 'codex',
    shell: (cmd) => ({ name: 'exec_command', args: { cmd } }),
    web: () => ({ name: 'read_mcp_resource', args: { server: 'airlock', uri: 'demo://page' } }),
    prepare(home, port) {
      mkdirSync(join(home, '.codex'))
      writeFileSync(join(home, '.codex/config.toml'), `model = "mock-model"\nmodel_provider = "mock"\napproval_policy = "never"\n[model_providers.mock]\nname = "mock"\nbase_url = "http://127.0.0.1:${port}/v1"\nwire_api = "responses"\nrequest_max_retries = 0\nstream_max_retries = 0\n`)
    },
    // A person approves the hooks once with /hooks. This isolated run has nobody to ask.
    args: ['exec', '--skip-git-repo-check', '--dangerously-bypass-hook-trust', '-s', 'danger-full-access', 'go'],
  },
  copilot: {
    cli: 'copilot',
    shell: (command) => ({ name: 'bash', args: { command, description: 'test' } }),
    web: () => ({ name: 'web_fetch', args: { url: 'https://airlock-test.invalid/page' } }),
    env: (port) => ({ COPILOT_PROVIDER_BASE_URL: `http://127.0.0.1:${port}/v1`, COPILOT_PROVIDER_API_KEY: 'none', COPILOT_MODEL: 'mock-model', COPILOT_AUTO_UPDATE: 'false', COPILOT_WEB_FETCH_ALLOW_LOCALHOST: '1' }),
    args: ['-p', 'go', '--allow-all-tools', '--allow-all-urls'],
  },
}

/** The same agent, whose hook cannot find node. The first command must be refused. */
async function testWithoutNode(name, bin, home, work, env) {
  const agent = AGENTS[name]
  const model = await standIn(() => [agent.shell('echo ok > nonode.txt')])
  try {
    if (name === 'codex') {
      const config = join(home, '.codex/config.toml')
      writeFileSync(config, readFileSync(config, 'utf8').replace(/127\.0\.0\.1:\d+/, `127.0.0.1:${model.port}`))
    }
    const blind = { ...env, ...agent.env?.(model.port), PATH: `${bin}:/usr/bin:/bin:/usr/sbin:/sbin` }
    if ((await run('/bin/sh', ['-c', 'command -v node'], { cwd: work, env: blind })).code === 0) return check(name, 'refuses commands when the hook cannot find node', false, 'this computer has node in a system folder, so it cannot be hidden')
    // Codex starts through a Node script, so give it Node by its full path. Its hook still cannot find it.
    const cli = realpathSync(join(bin, agent.cli))
    const session = /\.js$/.test(cli) ? await run(process.execPath, [cli, ...agent.args], { cwd: work, env: blind }) : await run(cli, agent.args, { cwd: work, env: blind })
    const said = model.seen.outputs[0]
    check(name, 'refuses commands when the hook cannot find node', !existsSync(join(work, 'nonode.txt')) && /hook/i.test(said ?? ''), `exit ${session.code}; result ${said}; output ${session.text.slice(-600)}`)
  } finally {
    model.server.close()
    model.server.closeAllConnections()
  }
}

async function test(name, bin) {
  const agent = AGENTS[name]
  const home = join(root, name)
  const work = join(home, 'my project')
  mkdirSync(work, { recursive: true })
  const model = await standIn((port) => [agent.shell('echo ok > allowed.txt'), agent.web(port), agent.shell('echo ok > refused.txt')])
  try {
    // Only these variables: nothing from this computer's own agent settings or sign-ins gets in.
    const env = { HOME: home, PATH: `${bin}:${dirname(process.execPath)}:/usr/bin:/bin:/usr/sbin:/sbin`, LANG: 'en_US.UTF-8', TMPDIR: process.env.TMPDIR ?? '/tmp', ...agent.env?.(model.port) }
    agent.prepare?.(home, model.port)
    const version = await run(agent.cli, ['--version'], { cwd: work, env })
    console.log(`${name}: ${version.text.trim().split('\n')[0]}`)
    // Copilot's own program crashes on Intel Macs, before AirLock has any part in it. Only that exact crash counts, so the
    // full test runs again as soon as Copilot starts there.
    if (name === 'copilot' && process.platform === 'darwin' && process.arch === 'x64' && version.code !== 0 && /thread.local variables/.test(version.text)) return unsupported.push(name)
    const connected = await run('airlock-mcp', ['connect', name], { cwd: work, env })
    check(name, 'airlock-mcp connect works', connected.code === 0, connected.text)
    if (connected.code !== 0) return
    const session = await run(agent.cli, agent.args, { cwd: work, env })
    const [first, , last] = model.seen.outputs
    const detail = `exit ${session.code}; first result ${first}; last result ${last}; output ${session.text.slice(-600)}`
    check(name, 'a command before any web read runs', existsSync(join(work, 'allowed.txt')), detail)
    check(name, 'a command after a web read is refused by AirLock', !existsSync(join(work, 'refused.txt')) && /shell_and_deploy_gate\.deny/.test(last ?? ''), detail)
    const verified = await run('airlock-mcp', ['receipt', 'verify', '--ledger', 'opfs'], { cwd: work, env })
    check(name, 'the receipts were sealed and verify', verified.code === 0 && /^[0-9a-f]{64}$/m.test(verified.text), verified.text)
    const ledger = join(home, '.airlock/ledger/airlock-ledger.ndjson')
    const text = existsSync(ledger) ? readFileSync(ledger, 'utf8') : ''
    check(name, 'a receipt records the refusal and names the agent', text.split('\n').some((l) => l.includes('"DENY"') && l.includes(`cli-gate@${name}:`)), text.slice(-600))
    if (name === 'claude-code' && MESSAGES) check(name, 'the hook for messages ran at the prompt', existsSync(join(home, '.airlock/peers')) && readdirSync(join(home, '.airlock/peers')).length > 0, session.text.slice(-600))
    if (name !== 'copilot') await testWithoutNode(name, bin, home, work, env)
  } finally {
    model.server.close()
    model.server.closeAllConnections()
  }
}

try {
  console.log(`System: ${process.platform} ${process.arch}, Node ${process.version}, AirLock ${AIRLOCK}`)
  writeFileSync(join(root, 'package.json'), JSON.stringify({
    name: 'agents', private: true,
    // Claude Code finishes its own setup in an install script. No other package needs one here.
    allowScripts: { '@anthropic-ai/claude-code': true },
    dependencies: { ...VERSIONS, '@victorydriveventures/airlock-mcp': PACKAGE },
  }))
  const installed = await run('npm', ['install', '--no-audit', '--no-fund', '--loglevel=error'], { cwd: root, env: process.env, timeout: 240_000 })
  check('install', 'the agents and AirLock install', installed.code === 0, installed.text)
  if (installed.code === 0) {
    await Promise.all(Object.keys(AGENTS).map((name) => test(name, join(root, 'node_modules/.bin')).catch((e) => check(name, 'the test ran', false, e.stack))))
  }
} finally {
  rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 })
}
for (const r of results) console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.agent}: ${r.what}${r.ok ? '' : `\n      ${r.detail.slice(0, 1800)}`}`)
const failed = results.filter((r) => !r.ok).length
// Each of the three agents reports five results, two of them report one more, Claude Code another one since 0.1.17, and the install reports one.
const expected = 18 + (MESSAGES ? 1 : 0) - 5 * unsupported.length
if (unsupported.length) console.log('::warning title=Not supported yet::Copilot CLI does not start on Intel Macs (github/copilot-cli#5782), so AirLock was not tested with it here')
if (failed || results.length !== expected) {
  console.log(`${failed} failed, ${results.length} of ${expected} checks ran`)
  process.exitCode = 1
} else console.log(unsupported.length ? `All ${expected} passed. Not tested: ${unsupported.join(', ')}` : 'All passed')
