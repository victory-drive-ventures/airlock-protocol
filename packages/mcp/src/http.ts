// SPDX-License-Identifier: Apache-2.0
// Optional Streamable HTTP transport (MCP 2026-07-28). Loopback only; every request needs the bearer token.
import { createHash, timingSafeEqual } from 'node:crypto'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { httpBinding } from '../../../src/wire/index'
import { PROTOCOL, rpcError, type AirlockServer } from './server'

const MAX_BODY = 1024 * 1024
const digest = (s: string) => createHash('sha256').update(s).digest()

export async function startHttp(airlock: AirlockServer, port: number, token: string): Promise<Server> {
  const expected = digest(`Bearer ${token}`)
  const { createServer } = await import('node:http')
  const server = createServer((req, res) => {
    route(airlock, expected, req, res).catch(() => {
      if (!res.headersSent) json(res, 500, rpcError(null, -32603, 'Internal error'))
      else res.destroy()
    })
  })
  server.requestTimeout = 15_000
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => resolve(server))
  })
}

function json(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers }).end(JSON.stringify(body))
}

function headerProblem(req: IncomingMessage, m: { method?: unknown; params?: { name?: unknown; _meta?: Record<string, unknown> } }): string | null {
  if (req.headers['mcp-method'] !== m.method) return 'Mcp-Method does not match the body'
  if (m.method === 'tools/call') {
    let name = req.headers['mcp-name']
    const encoded = typeof name === 'string' ? /^=\?base64\?(.*)\?=$/.exec(name) : null
    if (encoded) name = Buffer.from(encoded[1]!, 'base64').toString('utf8')
    if (name !== m.params?.name) return 'Mcp-Name does not match the body'
  }
  return m.params?._meta?.['io.modelcontextprotocol/protocolVersion'] === req.headers['mcp-protocol-version'] ? null : 'MCP-Protocol-Version does not match the body'
}

async function route(airlock: AirlockServer, expected: Buffer, req: IncomingMessage, res: ServerResponse): Promise<void> {
  if (req.url !== '/mcp') return void res.writeHead(404).end()
  const origin = req.headers.origin
  if (origin !== undefined && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin)) return json(res, 403, rpcError(null, -32600, 'Origin not allowed'))
  if (!timingSafeEqual(digest(req.headers.authorization ?? ''), expected)) {
    const { decision, receipt, challenge, body } = await airlock.unauthenticated()
    const { status, headers } = httpBinding(decision, receipt, { challenge })
    return json(res, status ?? 403, body, headers)
  }
  if (req.method !== 'POST') return void res.writeHead(405, { Allow: 'POST' }).end()

  const chunks: Buffer[] = []
  let size = 0
  for await (const c of req) {
    size += (c as Buffer).length
    if (size > MAX_BODY) return json(res, 413, rpcError(null, -32600, 'Request too large'), { Connection: 'close' })
    chunks.push(c as Buffer)
  }
  let message: { id?: string | number; method?: unknown; params?: { name?: unknown; _meta?: Record<string, unknown> } }
  try {
    message = JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    return json(res, 400, rpcError(null, -32700, 'Parse error'))
  }
  if (message === null || typeof message !== 'object' || Array.isArray(message)) return json(res, 400, rpcError(null, -32600, 'Invalid Request'))
  const id = message.id ?? null
  const version = req.headers['mcp-protocol-version']
  if (version !== undefined && version !== PROTOCOL) return json(res, 400, rpcError(id, -32022, 'Unsupported protocol version', { supported: [PROTOCOL], requested: version }))
  if (message.id !== undefined) {
    const problem = version === undefined ? 'MCP-Protocol-Version is required' : headerProblem(req, message)
    if (problem) return json(res, 400, rpcError(id, -32020, `Header mismatch: ${problem}`))
    // The handshake was removed from this revision; it stays available on stdio only.
    if (message.method === 'initialize') return json(res, 404, rpcError(id, -32601, 'Method not found'))
  }
  const reply = await airlock.handle(message)
  if (reply === null) return void res.writeHead(202).end()
  const code = (reply.error as { code?: number } | undefined)?.code
  json(res, code === -32601 ? 404 : code === -32600 || code === -32022 ? 400 : 200, reply)
}
