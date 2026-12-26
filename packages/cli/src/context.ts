// SPDX-License-Identifier: Apache-2.0
// The context record kept beside a v1 receipt: which policy and tool map decided, a keyed hash of the exact
// call, and which agent made it. Receipt v1 keeps its fields; the record names its receipt by hash.
import { createHash, createHmac } from 'node:crypto'
import type { ReceiptContext } from '../../../src/lib/ledger'
import { actionKey } from './state'

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const text = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined)
export const sha256 = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex')

/** RFC 8785 for parsed JSON. canonicalStringify drops a "__proto__" key, so two different calls could share a hash. */
export function canonicalCall(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalCall).join()}]`
  return isObject(v) ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalCall(v[k])}`).join()}}` : JSON.stringify(v)
}

/** Apps whose hook marks every subagent call, so a call without the mark is the lead agent's. Devin is not known to. */
const MARKS_SUBAGENTS = ['claude-code', 'codex', 'copilot', 'grok-build']

/**
 * `main`, a short hash that tells subagents of one session apart, or null when the app does not say.
 * It only describes: a missing or odd id is null and never changes the decision.
 */
export function agentTag(payload: unknown, app: string | undefined, session: string): string | null {
  if (!isObject(payload)) return null
  const tag = (id: string): string => sha256(`airlock:agent:${session}:${id}`).slice(0, 12)
  if ('toolCall' in payload) {
    const [root, id] = [text(payload.rootConversationId), text(payload.conversationId)]
    return !root || !id ? null : root === id ? 'main' : tag(id)
  }
  const sub = 'subagentType' in payload ? payload.session_id : payload.agent_id
  if (sub !== undefined) return text(sub) ? tag(sub as string) : null
  return app !== undefined && MARKS_SUBAGENTS.includes(app) ? 'main' : null
}

/** Short identifiers only, so no free text from a payload reaches the ledger. */
export function appFacts(payload: unknown): ReceiptContext['app'] {
  const pick = (v: unknown, form: RegExp): string | null => (typeof v === 'string' && form.test(v) ? v : null)
  return isObject(payload) ? { mode: pick(payload.permission_mode, MODE), model: pick(payload.model, MODEL) } : { mode: null, model: null }
}
const MODE = /^[A-Za-z][\w-]{0,31}$/
const MODEL = /^[A-Za-z0-9][\w.:/@[\]-]{0,99}$/

export interface CallFacts {
  readonly agent?: string | null
  readonly app?: ReceiptContext['app']
  /** The key of `airlock observe`'s marks, when the app runs it. */
  readonly key?: string
}

/** `outcome` is filled in when the receipt is sealed, because the tool has not run yet. */
export function buildContext(receipt: string, call: { tool: string; args: unknown }, hashes: Pick<ReceiptContext, 'policy_sha256' | 'tool_map'>, facts: CallFacts): ReceiptContext {
  const { kid, key } = actionKey()
  const mac = createHmac('sha256', key).update(canonicalCall({ v: 1, tool: call.tool, args: call.args })).digest('hex')
  return { v: 1, receipt_sha256: sha256(receipt), ...hashes, action: { alg: 'HMAC-SHA256', kid, mac }, agent: facts.agent ?? null, app: facts.app ?? { mode: null, model: null }, call: facts.key ?? null, outcome: null }
}

const HEX = /^[0-9a-f]{64}$/
/** Only the known fields come back, so nothing else in a pending file can reach the ledger. */
export function parseContext(raw: string): ReceiptContext | null {
  try {
    const { v, receipt_sha256, policy_sha256, tool_map, action, agent, app, call } = JSON.parse(raw) as ReceiptContext
    const { alg, kid, mac } = action
    // The gate names both a policy and a map; `airlock observe` names neither.
    const decided = policy_sha256 !== null && tool_map !== null
    const map = decided ? { builtin_sha256: tool_map.builtin_sha256, operator_sha256: tool_map.operator_sha256 } : null
    const named = decided ? HEX.test(policy_sha256) && HEX.test(map!.builtin_sha256) && (map!.operator_sha256 === null || HEX.test(map!.operator_sha256)) : policy_sha256 === null && tool_map === null
    const ok = v === 1 && named && [receipt_sha256, mac].every((h) => HEX.test(h)) && alg === 'HMAC-SHA256' && /^[0-9a-f]{16}$/.test(kid) && (agent === null || /^(main|[0-9a-f]{12})$/.test(agent)) && (app.mode === null || MODE.test(app.mode)) && (app.model === null || MODEL.test(app.model)) && (call === null || HEX.test(call))
    return ok ? { v, receipt_sha256, policy_sha256, tool_map: map, action: { alg, kid, mac }, agent, app: { mode: app.mode, model: app.model }, call, outcome: null } : null
  } catch {
    return null
  }
}
