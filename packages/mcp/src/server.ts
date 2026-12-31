// SPDX-License-Identifier: Apache-2.0
// Transport-free MCP server. It answers the stateless 2026-07-28 protocol (`server/discover`, version in
// each request's _meta) and, for older stdio clients, the `initialize` handshake.
import { createSigningIdentity, type SigningIdentity } from '@airlock/tarmac'
import type { Decision } from '../../../spec/airlock-pep'
import { allowMeta, buildReceipt, ChallengeStore, mcpDecisionError, signCompactReceipt } from '../../../src/wire/index'
import { outcome } from '../../cli/src/approve'
import { decide, loadPolicy, toToolCall, type Evaluate, type GateOptions } from '../../cli/src/gate'
import { GateError } from '../../cli/src/io'
import { verifyLedger } from '../../cli/src/seal'
import { publishKey } from '../../cli/src/state'

export const PROTOCOL = '2026-07-28'
const LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26']
const VERSION_KEY = 'io.modelcontextprotocol/protocolVersion'
const SCHEMES = ['SD-JWT+DPoP', 'Noir/UltraHonk']
declare const __AIRLOCK_VERSION__: string
const INFO = { name: 'com.victorydriveventures/airlock', title: 'AirLock', version: __AIRLOCK_VERSION__ }
const INSTRUCTIONS = 'airlock_check reports how the local policy would decide a tool call. It does not block anything: blocking is done by the PreToolUse hook.'

const TOOLS = [
  {
    name: 'airlock_check',
    title: 'Check a tool call against the policy',
    description: 'Evaluates one tool call against the local AirLock policy and returns the decision with a signed receipt. Does not run the tool.',
    inputSchema: {
      type: 'object',
      properties: {
        tool_name: { type: 'string', description: 'Tool name as the client reports it, e.g. Bash' },
        tool_input: { type: 'object', description: 'Arguments of the tool call' },
        session_id: { type: 'string', description: 'Session whose recorded taint applies' },
        requestState: { type: 'string', description: 'Opaque MCP requestState, for clients without sessions' },
      },
      required: ['tool_name', 'tool_input'],
      anyOf: [{ required: ['session_id'] }, { required: ['requestState'] }],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  },
  {
    name: 'airlock_ledger_verify',
    title: 'Verify the receipt ledger',
    description: 'Recomputes the receipt hash chain and checks every seal signature.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'airlock_wait',
    title: 'Wait for a person to answer a refused call',
    description: 'Waits up to 25 seconds for a person to allow or deny a call that AirLock refused. Call it again while the answer is "waiting". It cannot allow anything itself.',
    inputSchema: { type: 'object', properties: { code: { type: 'string', pattern: '^[0-9a-f]{8}$', description: 'The code in the refusal' } }, required: ['code'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
] as const

const WAIT_MS = 25_000
const OUTCOMES = {
  approved: 'A person allowed it. Repeat the call unchanged, within 10 minutes.',
  denied: 'A person said no. Do not repeat the call or look for a way around it.',
  unlocked: 'A person unlocked this session. Try the call again. AirLock checks it as always.',
  cleared: 'A person took this request off their list without allowing it. Do not repeat the call or look for a way around it. Say what is left to do, and ask before you try it again.',
  waiting: 'No answer yet. Call this tool again to keep waiting.',
  unknown: 'There is no refused call with this code from the last 60 minutes.',
}
/** Whether this message only waits, so that others need not wait for it. */
export const waits = (m: unknown): boolean => object(m) && m.method === 'tools/call' && object(m.params) && m.params.name === 'airlock_wait'

type Id = string | number | null
type Reply = Record<string, unknown>
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
export const rpcError = (id: Id, code: number, message: string, data?: unknown): Reply => ({ jsonrpc: '2.0', id, error: { code, message, ...(data === undefined ? {} : { data }) } })

export class AirlockServer {
  readonly #evaluate: Evaluate
  readonly #signer: SigningIdentity
  readonly #options: GateOptions
  readonly #challenges = new ChallengeStore()

  private constructor(evaluate: Evaluate, signer: SigningIdentity, options: GateOptions) {
    this.#evaluate = evaluate
    this.#signer = signer
    this.#options = options
  }

  static async create(options: GateOptions): Promise<AirlockServer> {
    const evaluate = await loadPolicy(options.policyPath)
    const signer = await createSigningIdentity()
    publishKey(signer)
    return new AirlockServer(evaluate, signer, options)
  }

  /** The policy's own answer to an unauthenticated HTTP request: a 401 challenge (AIRLOCK-WIRE-v1 §2.3). */
  async unauthenticated() {
    const input = { action: 'http.challenge.401_handshake', taint_lineage: ['UNTRUSTED_EXTERNAL'] }
    const decision = this.#evaluate(input)
    const receipt = await signCompactReceipt(buildReceipt(input, decision, 0, 'mcp-http:unauthenticated'), this.#signer)
    const challenge = decision.status === 'CHALLENGE_REQUIRED' ? this.#challenges.mint(['Bearer']) : undefined
    return { decision, receipt, challenge, body: mcpDecisionError(null, decision, receipt, challenge) }
  }

  /** Answers one JSON-RPC message; null for a notification. */
  async handle(message: unknown): Promise<Reply | null> {
    if (!object(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') return rpcError(null, -32600, 'Invalid Request')
    if (message.id === undefined) return null
    const id = message.id as Id
    if (typeof id !== 'string' && typeof id !== 'number') return rpcError(null, -32600, 'Invalid Request')
    const params = object(message.params) ? message.params : {}
    const version = object(params._meta) ? params._meta[VERSION_KEY] : undefined
    if (version !== undefined && version !== PROTOCOL) return rpcError(id, -32022, 'Unsupported protocol version', { supported: [PROTOCOL], requested: version })
    const ok = (result: Reply): Reply => ({ jsonrpc: '2.0', id, result: { resultType: 'complete', ...result } })
    switch (message.method) {
      case 'server/discover':
        return ok({ supportedVersions: [PROTOCOL], capabilities: { tools: {} }, _meta: { 'io.modelcontextprotocol/serverInfo': INFO }, instructions: INSTRUCTIONS, ttlMs: 3_600_000, cacheScope: 'public' })
      case 'initialize':
        return ok({ protocolVersion: LEGACY.includes(params.protocolVersion as string) ? params.protocolVersion : LEGACY[0], capabilities: { tools: {} }, serverInfo: INFO, instructions: INSTRUCTIONS })
      case 'ping':
        return ok({})
      case 'tools/list':
        return ok({ tools: TOOLS, ttlMs: 3_600_000, cacheScope: 'public' })
      case 'tools/call':
        return this.#call(id, params, ok)
      default:
        return rpcError(id, -32601, 'Method not found')
    }
  }

  async #call(id: Id, params: Record<string, unknown>, ok: (r: Reply) => Reply): Promise<Reply> {
    const text = (value: unknown, isError = false): Reply => ({ content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value) }], ...(isError ? {} : { structuredContent: value }), isError })
    const args = params.arguments ?? {}
    if (params.name === 'airlock_ledger_verify') {
      try {
        const { count, head, sealed, pq } = await verifyLedger()
        return ok(text({ valid: true, receipts: count, sealed, head, post_quantum: pq.newest, ...(pq.alg && { post_quantum_alg: pq.alg }) }))
      } catch (e) {
        return ok(text(`Ledger verification failed: ${(e as Error).message}`, true))
      }
    }
    if (params.name === 'airlock_wait') {
      const code = object(args) ? args.code : undefined
      if (typeof code !== 'string' || !/^[0-9a-f]{8}$/.test(code)) return rpcError(id, -32602, 'code must be the 8 characters in the refusal')
      const answer = await outcome(code, WAIT_MS)
      return ok(text({ answer, next: OUTCOMES[answer] }))
    }
    if (params.name !== 'airlock_check') return rpcError(id, -32602, 'Unknown tool')
    try {
      const { decision, receipt } = await decide(await toToolCall(args), this.#evaluate, { ...this.#options, source: 'mcp-check', remember: false })
      const compact = await signCompactReceipt(receipt, this.#signer)
      if (decision.allow) return ok({ ...text(decision), _meta: allowMeta(decision, compact) })
      // This server verifies no step-up proofs, so a challenge states what is needed and the call stays refused.
      return mcpDecisionError(id, decision, compact, decision.status === 'CHALLENGE_REQUIRED' ? this.#challenges.mint(SCHEMES) : undefined)
    } catch (e) {
      const known = e instanceof GateError
      const d: Decision = { allow: false, status: 'DENY', reason: known ? e.message : 'internal error', reason_code: known ? e.rule : 'airlock.gate.internal_error', blast_radius: 'HIGH', output_taint_lineage: [] }
      return mcpDecisionError(id, d)
    }
  }
}
