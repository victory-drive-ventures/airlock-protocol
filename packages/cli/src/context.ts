// SPDX-License-Identifier: Apache-2.0
// The context record kept beside a v1 receipt: which policy and tool map decided, a keyed hash of the exact
// call, and which agent made it. Receipt v1 keeps its fields; the record names its receipt by hash.
import { createHash, createHmac } from 'node:crypto'
import type { ReceiptContext } from '../../../src/lib/ledger'
import { projectOf } from './coverage'
import type { Helper } from './lease'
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

/** Who makes this call, for leases: null when it should say and does not, undefined for apps that leases do not cover. */
export function helperOf(payload: unknown, app: string | undefined, session: string): Helper | null | undefined {
  if (app !== 'claude-code' || !isObject(payload)) return
  const tag = agentTag(payload, app, session)
  return tag === null ? null : { tag, type: text(payload.agent_type) }
}

export interface CallFacts {
  /** Whether a tool named `Bash` is certain to be Bash or zsh. */
  readonly bash?: boolean
  readonly helper?: Helper | null
  readonly agent?: string | null
  readonly app?: ReceiptContext['app']
  /** The app's working folder, for relative paths. Only a keyed hash of its Git repository is recorded. */
  readonly cwd?: unknown
  /** The key of `airlock observe`'s marks, when the app runs it. */
  readonly key?: string
  /** Claude Code's own record of the session, which also names the calls that something else refused. */
  readonly record?: unknown
}

/** `outcome` is filled in when the receipt is sealed, because the tool has not run yet. */
export function buildContext(receipt: string, call: { tool: string; args: unknown }, hashes: Pick<ReceiptContext, 'policy_sha256' | 'policy_check_sha256' | 'tool_map' | 'local' | 'lease' | 'content' | 'approval'>, facts: CallFacts): ReceiptContext {
  const { kid, key } = actionKey()
  const project = projectOf(facts.cwd)
  const mac = createHmac('sha256', key).update(canonicalCall({ v: 1, tool: call.tool, args: call.args })).digest('hex')
  return { v: 1, receipt_sha256: sha256(receipt), ...hashes, action: { alg: 'HMAC-SHA256', kid, mac }, agent: facts.agent ?? null, app: facts.app ?? { mode: null, model: null }, call: facts.key ?? null, outcome: null, ...(project && { project }) }
}

const HEX = /^[0-9a-f]{64}$/
const actions = (v: unknown): boolean => v === undefined || (Array.isArray(v) && v.every((a) => typeof a === 'string' && /^[a-z0-9_.-]{1,200}$/.test(a)))
/** Every reason, so that TypeScript notices one that is missing here. */
const CONTENT = Object.keys({ control: 1, agent_settings: 1, destructive: 1, downloads: 1, network_path: 1, sends_address: 1, sends_search: 1, read_only: 1, project_check: 1, handoff: 1, outside_walls: 1 } satisfies Record<NonNullable<ReceiptContext['content']>, 1>)
const goodApproval = (a: NonNullable<ReceiptContext['approval']>): boolean => /^[0-9a-f]{8}$/.test(a.id) && (a.scope === 'call' || a.scope === 'edits') && (a.passkey === undefined || /^[\w-]{43}$/.test(a.passkey))
const goodLease = (l: NonNullable<ReceiptContext['lease']>): boolean => (l.sha256 === null || HEX.test(l.sha256)) && (l.refused === undefined || /^[a-z_]{1,40}$/.test(l.refused)) && actions(l.parent) && actions(l.requested)
/** Only the known fields come back, so nothing else in a pending file can reach the ledger. */
export function parseContext(raw: string): ReceiptContext | null {
  try {
    const { v, receipt_sha256, policy_sha256, policy_check_sha256: check, local, lease, content, approval, tool_map, action, agent, app, call, project } = JSON.parse(raw) as ReceiptContext
    const { alg, kid, mac } = action
    // The gate names both a policy and a map; `airlock observe` names neither.
    const decided = policy_sha256 !== null && tool_map !== null
    const map = decided ? { builtin_sha256: tool_map.builtin_sha256, operator_sha256: tool_map.operator_sha256 } : null
    const named = decided ? HEX.test(policy_sha256) && HEX.test(map!.builtin_sha256) && (map!.operator_sha256 === null || HEX.test(map!.operator_sha256)) : policy_sha256 === null && tool_map === null
    const ok = v === 1 && named && (check === undefined || (decided && HEX.test(check))) && (local === undefined || local === 'read' || local === 'would_refuse') && (lease === undefined || goodLease(lease)) && (content === undefined || (decided && CONTENT.includes(content))) && (approval === undefined || (decided && goodApproval(approval))) && [receipt_sha256, mac].every((h) => HEX.test(h)) && alg === 'HMAC-SHA256' && /^[0-9a-f]{16}$/.test(kid) && (agent === null || /^(main|[0-9a-f]{12})$/.test(agent)) && (app.mode === null || MODE.test(app.mode)) && (app.model === null || MODEL.test(app.model)) && (call === null || HEX.test(call)) && (project === undefined || HEX.test(project))
    return ok ? { v, receipt_sha256, policy_sha256, ...(check !== undefined && { policy_check_sha256: check }), ...(local !== undefined && { local }), ...(lease !== undefined && { lease: { sha256: lease.sha256, ...(lease.refused !== undefined && { refused: lease.refused }), ...(lease.parent && lease.requested && { parent: lease.parent, requested: lease.requested }) } }), ...(content !== undefined && { content }), ...(approval !== undefined && { approval: { id: approval.id, scope: approval.scope, ...(approval.passkey !== undefined && { passkey: approval.passkey }) } }), tool_map: map, action: { alg, kid, mac }, agent, app: { mode: app.mode, model: app.model }, call, outcome: null, ...(project !== undefined && { project }) } : null
  } catch {
    return null
  }
}
