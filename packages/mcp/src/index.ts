// SPDX-License-Identifier: Apache-2.0
// @victorydriveventures/airlock-mcp: the MCP server, plus the same `gate` / `receipt` commands the hooks use (shared code in packages/cli),
// so one entrypoint can serve both a plugin's MCP wiring and its hooks.
import { existsSync } from 'node:fs'
import { createInterface } from 'node:readline'
import { checkFailClosedEnv, envPath } from '../../cli/src/gate'
import { err, option, rejectUnknown } from '../../cli/src/io'
import { dispatch, usage, USAGE } from '../../cli/src/main'
import { startHttp } from './http'
import { AirlockServer, rpcError, waits } from './server'

const MCP_USAGE = `${USAGE}  airlock-mcp setup [--check | --remove] [--yes]   (finds your agents and connects them)
  airlock-mcp connect <agent> [--project <folder>]   (connects one agent)
  airlock-mcp connect claude-code --everywhere   (every project, for you)
  airlock-mcp connect claude-code --managed [--services <name,name>] [--remove]   (everyone on this computer; needs an administrator)
  airlock-mcp connect claude-code --cloud   (adds AirLock to a repository, for cloud sessions)
  airlock-mcp selftest [--list]   (puts our test cases to this copy of AirLock; runs none of them)
  airlock-mcp receipts [--watch | --daily] [--no-open]   (see your receipts in the browser)
  airlock-mcp receipts --every-morning [HH:MM | off]   (open yesterday's receipts each day)
  airlock-mcp --stdio [--map tools.json] [--policy policy.wasm]
  airlock-mcp --http <port> (needs AIRLOCK_HTTP_TOKEN, 32 characters or more; binds 127.0.0.1)
`

async function serve(args: readonly string[]): Promise<number> {
  try {
    rejectUnknown(args, ['--http', '--map', '--policy'], ['--stdio'])
    checkFailClosedEnv()
    const http = option(args, '--http')
    if ((http !== undefined) === args.includes('--stdio')) return usage(MCP_USAGE)
    const server = await AirlockServer.create({ policyPath: option(args, '--policy') ?? envPath('AIRLOCK_POLICY_WASM'), mapPath: option(args, '--map') ?? envPath('AIRLOCK_TOOL_MAP') })
    if (http !== undefined) {
      const port = Number(http)
      const token = process.env.AIRLOCK_HTTP_TOKEN ?? ''
      if (!Number.isInteger(port) || port < 0 || port > 65535 || token.length < 32) return usage(MCP_USAGE)
      const address = (await startHttp(server, port, token)).address()
      err(`airlock-mcp: listening on http://127.0.0.1:${typeof address === 'object' && address ? address.port : port}/mcp\n`)
      return 0
    }
    for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
      if (!line.trim()) continue
      let message: unknown
      try {
        message = JSON.parse(line)
      } catch {
        process.stdout.write(JSON.stringify(rpcError(null, -32700, 'Parse error')) + '\n')
        continue
      }
      const answer = server.handle(message).then((reply) => void (reply && process.stdout.write(JSON.stringify(reply) + '\n')))
      if (!waits(message)) await answer
    }
    return 0
  } catch (e) {
    err(`airlock-mcp: ${(e as Error).message}\n`)
    return 2
  }
}

const args = process.argv.slice(2)
// Setup, the self-test and the receipt viewer are their own files, next to this one in the npm package. The copies inside plugins do not have them.
// Look for them only when asked: a hook must not depend on this, whatever path its client starts it from.
const extra = ['setup', 'connect', 'receipts', 'selftest'].includes(args[0] ?? '') ? new URL(`./${args[0]}.mjs`, import.meta.url) : undefined
if (extra && existsSync(extra)) await import(extra.href)
else process.exitCode = args[0]?.startsWith('--') && args[0] !== '--help' ? await serve(args) : ((await dispatch(args)) ?? usage(MCP_USAGE))
