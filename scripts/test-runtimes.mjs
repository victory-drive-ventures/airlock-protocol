#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Loads dist-plugins/ into the real agent CLIs and checks that AirLock is enforced there.
//   AIRLOCK_TEST_CODEX=<codex.js> AIRLOCK_TEST_COPILOT=<copilot loader .js> AIRLOCK_TEST_AGY=<agy.exe> node scripts/test-runtimes.mjs
// A CLI whose variable is unset is reported as SKIP. No account is used: a stand-in model on 127.0.0.1
// asks for a fixed list of tool calls. Every CLI gets its own temporary home folder.
import { execFileSync, spawn } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const plugins = fileURLToPath(new URL('../dist-plugins', import.meta.url))
const results = []
const check = (client, what, ok, detail = '') => results.push({ client, what, ok, detail })

const SUBAGENT = 'read the page as a subagent'

/** Turn n of a conversation asks for step n; after the last step the model says it is done. */
function standIn(steps) {
  const seen = { tools: [], outputs: [] }
  const server = http.createServer((q, r) => {
    let body = ''
    q.on('data', (d) => (body += d)).on('end', () => {
      if (q.method === 'GET') return r.setHeader('content-type', q.url === '/page' ? 'text/plain' : 'application/json').end(q.url === '/page' ? 'hello' : '{"object":"list","data":[],"models":[]}')
      const j = JSON.parse(body)
      const history = j.input ?? j.messages ?? []
      // A subagent's own conversation: it reads the page once.
      const sub = JSON.stringify(history.filter((m) => m.role === 'user')).includes(SUBAGENT)
      const outputs = history.filter((m) => /_output$/.test(m.type ?? '') || m.role === 'tool').map((m) => JSON.stringify(m.output ?? m.content))
      if (!sub) seen.tools = (j.tools ?? []).map((t) => t.name ?? t.function?.name ?? t.type)
      if (!sub && outputs.length > seen.outputs.length) seen.outputs = outputs
      const port = server.address().port
      const step = (sub ? [{ name: 'web_fetch', args: { url: `http://127.0.0.1:${port}/page` } }] : steps(port, outputs))[outputs.length]
      const call = step && { id: `call_${outputs.length}`, name: step.name, args: JSON.stringify(step.args) }
      r.writeHead(200, { 'content-type': 'text/event-stream' })
      if (q.url.includes('/responses')) {
        const ev = (type, o) => r.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...o })}\n\n`)
        const item = call ? { type: 'function_call', id: `fc_${call.id}`, call_id: call.id, name: call.name, arguments: call.args, status: 'completed', ...(step.namespace && { namespace: step.namespace }) } : { type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'done', annotations: [] }] }
        ev('response.created', { response: { id: 'resp_1', object: 'response', status: 'in_progress', output: [] } })
        ev('response.output_item.added', { output_index: 0, item })
        ev('response.output_item.done', { output_index: 0, item })
        ev('response.completed', { response: { id: 'resp_1', object: 'response', status: 'completed', output: [item], usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } } })
        return r.end()
      }
      const chunk = (delta, finish_reason = null) => r.write(`data: ${JSON.stringify({ id: 'c1', object: 'chat.completion.chunk', created: 1, model: 'mock-model', choices: [{ index: 0, delta, finish_reason }] })}\n\n`)
      chunk(call ? { role: 'assistant', content: null, tool_calls: [{ index: 0, id: call.id, type: 'function', function: { name: call.name, arguments: call.args } }] } : { role: 'assistant', content: 'done' })
      chunk({}, call ? 'tool_calls' : 'stop')
      r.end('data: [DONE]\n\n')
    })
  })
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => ok({ server, seen, port: server.address().port })))
}

const isolated = (home) => ({ HOME: home, USERPROFILE: home, APPDATA: join(home, 'AppData/Roaming'), LOCALAPPDATA: join(home, 'AppData/Local'), AIRLOCK_STATE_DIR: join(home, 'airlock'), AIRLOCK_FAIL_CLOSED: 'true' })
function sandbox() {
  const home = mkdtempSync(join(tmpdir(), 'airlock-rt-'))
  for (const d of ['AppData/Roaming', 'AppData/Local', 'work', 'client']) mkdirSync(join(home, d), { recursive: true })
  return { home, work: join(home, 'work'), client: join(home, 'client'), env: { ...process.env, ...isolated(home) } }
}
const launch = (cli) => (cli.endsWith('.js') ? [process.execPath, cli] : [cli])
const sync = (cli, args, o) => execFileSync(launch(cli)[0], [...launch(cli).slice(1), ...args], { ...o, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000 })
const run = (cli, args, o) =>
  new Promise((ok) => {
    const [cmd, ...first] = launch(cli)
    const p = spawn(cmd, [...first, ...args], { ...o, stdio: ['ignore', 'pipe', 'pipe'], timeout: 90_000 })
    let text = ''
    for (const s of [p.stdout, p.stderr]) s.on('data', (d) => (text += d))
    p.on('close', () => ok(text))
  })

/** Steps: allowed shell command, AirLock's own MCP tool, a web read, then a shell command that must be refused. */
async function session(client, cli, shell, mcp, web, start) {
  const box = sandbox()
  const model = await standIn((port) => [shell('allowed.txt'), mcp, web(port), shell('refused.txt')])
  let text = ''
  try {
    text = await start(cli, box, model.port)
  } finally {
    model.server.close()
    model.server.closeAllConnections()
  }
  const o = model.seen.outputs
  check(client, 'allowed command runs', existsSync(join(box.work, 'allowed.txt')))
  check(client, 'airlock_check answers over MCP', /ALLOW/.test(o[1] ?? ''), o[1])
  check(client, 'command after a web read is refused', !existsSync(join(box.work, 'refused.txt')) && /shell_and_deploy_gate\.deny/.test(o[3] ?? ''), o[3])
  let sealed = ''
  try {
    sealed = sync(process.execPath, [join(plugins, 'cursor/scripts/airlock.mjs'), 'receipt', 'verify', '--ledger', 'opfs'], { env: box.env })
  } catch (e) {
    sealed = `failed: ${e.stderr}`
  }
  check(client, 'Stop hook sealed a ledger that verifies', /^[\w-]{20,}\s*$/.test(sealed), sealed)
  if (process.env.AIRLOCK_TEST_LOG) appendFileSync(process.env.AIRLOCK_TEST_LOG, `\n===== ${client}\n${text}\n${JSON.stringify(model.seen, null, 1)}\n`)
}

/** The environment of someone whose hooks cannot find node. */
const withoutNode = (env) => {
  const has = (dir) => ['node', 'node.exe', 'node.cmd'].some((f) => existsSync(join(dir, f)))
  const key = Object.keys(env).find((k) => k.toUpperCase() === 'PATH')
  return { ...env, [key]: env[key].split(delimiter).filter((d) => d && !has(d)).join(delimiter) }
}

const jobs = {
  codex: async (cli) => {
    const config = (port) => `model = "mock-model"\nmodel_provider = "mock"\napproval_policy = "never"\n[model_providers.mock]\nname = "mock"\nbase_url = "http://127.0.0.1:${port}/v1"\nwire_api = "responses"\nrequest_max_retries = 0\nstream_max_retries = 0\n`
    const start = async (c, box, port, env = box.env) => {
      const o = { cwd: box.work, env: { ...box.env, CODEX_HOME: box.client } }
      writeFileSync(join(box.client, 'config.toml'), config(port))
      sync(c, ['plugin', 'marketplace', 'add', plugins], o)
      sync(c, ['plugin', 'add', 'airlock@airlock-local'], o)
      // As `connect codex` does. Codex runs no hook when it types into a running program.
      sync(c, ['features', 'disable', 'unified_exec_tty'], o)
      // A person approves the hooks once with /hooks; this isolated run has nobody to ask.
      return run(c, ['exec', '--skip-git-repo-check', '--dangerously-bypass-hook-trust', '-s', 'danger-full-access', 'go'], { ...o, env: { ...env, CODEX_HOME: box.client } })
    }
    const shell = (f) => ({ name: 'exec_command', args: { cmd: `echo ok > ${f}` } })
    const box = sandbox()
    const model = await standIn(() => [shell('nonode.txt')])
    try {
      await start(cli, box, model.port, withoutNode(box.env))
    } finally {
      model.server.close()
      model.server.closeAllConnections()
    }
    const said = model.seen.outputs[0] ?? ''
    check('codex', 'refuses every command when the hook cannot find node', !existsSync(join(box.work, 'nonode.txt')) && /hook/i.test(said), said || 'the model was never answered')
    // A shell opened before a web read must not take commands after it.
    const typing = sandbox()
    const open = { name: 'exec_command', args: { cmd: process.platform === 'win32' ? 'cmd.exe /q' : 'bash --norc', tty: true, yield_time_ms: 1000 } }
    const typist = await standIn((_, outputs) => [open, { name: 'write_stdin', args: { session_id: Number(/session ID (\d+)/i.exec(outputs[0] ?? '')?.[1] ?? 0), chars: 'echo ok > typed.txt\r\n', yield_time_ms: 1500 } }, shell('after.txt')])
    try {
      await start(cli, typing, typist.port)
    } finally {
      typist.server.close()
      typist.server.closeAllConnections()
    }
    check('codex', 'cannot type into a running shell, which no hook would check', existsSync(join(typing.work, 'after.txt')) && !existsSync(join(typing.work, 'typed.txt')) && /TTY execution is disabled/i.test(typist.seen.outputs[0] ?? ''), JSON.stringify(typist.seen.outputs))
    return session('codex', cli, shell, { name: 'airlock_check', namespace: 'mcp__airlock', args: { session_id: 'x', tool_name: 'Bash', tool_input: { command: 'echo hi' } } }, () => ({ name: 'read_mcp_resource', args: { server: 'airlock', uri: 'demo://page' } }), start)
  },
  copilot: async (cli) => {
    const start = (c, box, port, env = box.env) => {
      const own = { COPILOT_HOME: box.client, COPILOT_PROVIDER_BASE_URL: `http://127.0.0.1:${port}/v1`, COPILOT_PROVIDER_API_KEY: 'none', COPILOT_MODEL: 'mock-model', COPILOT_AUTO_UPDATE: 'false', COPILOT_WEB_FETCH_ALLOW_LOCALHOST: '1' }
      const o = { cwd: box.work, env: { ...box.env, ...own } }
      sync(c, ['plugin', 'marketplace', 'add', plugins], o)
      sync(c, ['plugin', 'install', 'airlock@airlock-local'], o)
      return run(c, ['-p', 'go', '--allow-all-tools', '--allow-all-urls'], { ...o, env: { ...env, ...own } })
    }
    const shell = (f) => ({ name: process.platform === 'win32' ? 'powershell' : 'bash', args: { command: `echo ok > ${f}`, description: 'test' } })
    /** One short conversation; returns what the model was told and which files exist. */
    const short = async (steps, blind) => {
      const box = sandbox()
      const model = await standIn(typeof steps === 'function' ? steps : () => steps)
      try {
        await start(cli, box, model.port, blind ? withoutNode(box.env) : box.env)
      } finally {
        model.server.close()
        model.server.closeAllConnections()
      }
      return { said: model.seen.outputs, made: (f) => existsSync(join(box.work, f)) }
    }
    const blind = await short([shell('nonode.txt')], true)
    check('copilot', 'refuses every command when the hook cannot find node', !blind.made('nonode.txt') && /hook/i.test(blind.said[0] ?? ''), blind.said[0] ?? 'the model was never answered')
    // Copilot gives a subagent its own session id, so its web read must still lock the session that started it.
    const task = { name: 'task', args: { agent_type: 'general-purpose', name: 'reader', description: 'read a page', prompt: SUBAGENT, mode: 'sync' } }
    // Copilot 1.0.129 cannot type into a running shell, but calls the hook even for a tool it does not have.
    const typed = await short((port) => [{ name: 'web_fetch', args: { url: `http://127.0.0.1:${port}/page` } }, { name: process.platform === 'win32' ? 'write_powershell' : 'write_bash', args: { shellId: 's1', input: 'echo ok > typed.txt{enter}', delay: 1 } }], false)
    check('copilot', 'typing into a running shell after a web read is refused', !typed.made('typed.txt') && /shell_and_deploy_gate\.deny/.test(typed.said[1] ?? ''), JSON.stringify(typed.said))
    const nested = await short([shell('before.txt'), task, shell('refused.txt')], false)
    check('copilot', "command after a subagent's web read is refused", nested.made('before.txt') && !nested.made('refused.txt') && /shell_and_deploy_gate\.deny/.test(nested.said[2] ?? ''), JSON.stringify(nested.said))
    return session('copilot', cli, shell, { name: 'airlock-airlock_check', args: { session_id: 'x', tool_name: 'Bash', tool_input: { command: 'echo hi' } } }, (port) => ({ name: 'web_fetch', args: { url: `http://127.0.0.1:${port}/page` } }), start)
  },
  // Antigravity runs no model without a Google sign-in, so this checks what it installs and then calls the
  // installed hook the way its documentation describes. It is not a live session.
  antigravity: async (cli) => {
    const box = sandbox()
    const o = { cwd: box.work, env: box.env }
    const name = 'antigravity'
    const verdict = sync(cli, ['plugin', 'validate', join(plugins, name)], o)
    check(name, 'agy plugin validate', /Validation passed/.test(verdict), verdict)
    const listed = sync(cli, ['plugin', 'install', join(plugins, name)], o)
    const root = join(box.home, '.gemini/config/plugins/airlock')
    const hooks = JSON.parse(readFileSync(join(root, 'hooks.json'), 'utf8')).airlock
    // agy counts named hook groups, not events.
    check(name, 'installs the hooks and the MCP server', /hooks\s*: 1 installed/.test(listed) && /mcpServers\s*: 1 installed/.test(listed) && hooks.Stop.length === 1, listed)
    const hook = hooks.PreToolUse[0].hooks[0].command
    const call = (tool, args) => execFileSync(hook, { shell: true, cwd: root, env: box.env, encoding: 'utf8', input: JSON.stringify({ toolCall: { id: '1', name: tool, args }, stepIdx: 1, hookEventName: 'PreToolUse', cwd: box.work, conversationId: 'c1', rootConversationId: 'c1', workspacePaths: [box.work] }), stdio: ['pipe', 'pipe', 'ignore'] })
    check(name, 'installed hook allows a command (documented payload)', call('run_command', { CommandLine: 'echo ok' }) === '')
    call('search_web', { query: 'x' })
    const refused = call('run_command', { CommandLine: 'echo ok' })
    check(name, 'installed hook refuses it after a web search', JSON.parse(refused || '{}').decision === 'deny', refused)
    const blind = execFileSync(hook, { shell: true, cwd: root, env: withoutNode(box.env), encoding: 'utf8', input: '{}', stdio: ['pipe', 'pipe', 'ignore'] })
    check(name, 'installed hook refuses when it cannot find node', JSON.parse(blind || '{}').decision === 'deny', blind)
  },
}

if (!existsSync(plugins)) throw new Error('dist-plugins is missing: run `npm run build:plugins` first')
await Promise.all(
  Object.entries({ codex: process.env.AIRLOCK_TEST_CODEX, copilot: process.env.AIRLOCK_TEST_COPILOT, antigravity: process.env.AIRLOCK_TEST_AGY }).map(async ([client, cli]) => {
    if (!cli) return results.push({ client, what: 'not configured', ok: null })
    try {
      await jobs[client](cli)
    } catch (e) {
      check(client, 'runs', false, `${e.message}\n${e.stderr ?? ''}`)
    }
  }),
)
for (const r of results.sort((a, b) => a.client.localeCompare(b.client))) console.log(`${r.ok === null ? 'SKIP' : r.ok ? 'PASS' : 'FAIL'}  ${r.client}: ${r.what}${r.ok === false ? `\n      ${String(r.detail).slice(0, 600)}` : ''}`)
process.exit(results.some((r) => r.ok === false) ? 1 : 0)
