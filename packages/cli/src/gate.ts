// SPDX-License-Identifier: Apache-2.0
// `airlock gate`: one tool call in, one policy decision out. There is no fail-open path.
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { canonicalStringify, createWasmPolicy, sha256Hex } from '@airlock/tarmac'
import type { Decision, PolicyInput } from '../../../spec/airlock-pep'
import type { ReceiptContext } from '../../../src/lib/ledger'
import { buildReceipt, type WireReceipt } from '../../../src/wire/index'
import { approvedBy, offer, passOutside, type Approval } from './approve'
import { agentTag, appFacts, buildContext, helperOf, type CallFacts } from './context'
import { err, GateError, oneLine, option, out, readStdin, rejectUnknown } from './io'
import { changedFiles, CONTROL, EGRESS, hiddenFetch, inspect, normal, realPath, SHELLS } from './inspect'
import { planCommand } from './commandfiles'
import { planEdits } from './coverage'
import { checkLease } from './lease'
import { noteStep } from './live'
import { fromOutside, readPath } from './localfile'
import { absentProgram, liftIfNeverRan, oneConnection } from './neverran'
import { messageOf, noteMessage, watched } from './peers'
import { shippedCheck } from './policycheck'
import { canTrust } from './sites'
import { keepDatabases } from './databases'
import { saveWork } from './saved'
import { noteStop, often } from './stops'
import { causeOf, leavesPage, lockedBy, sourcesOf, trustHint, UNKNOWN, untrusted } from './trust'
import { hasPhone } from './passkey'
import { alwaysRefused, serviceFor } from './unlisted'
import { addClones, addLinks, addSources, addTaint, callKey, changedSince, hasLink, hasLocal, keepCopies, linkParent, markCall, markLocal, markTouched, noteBrought, OTHER, readClones, readHosts, readTaint, restrictive, rootOf, stoppedBy, wasTouched, writeAsk, watchFiles, writeCallFile, writePending } from './state'
import { readOnly } from './readonly'
import { BUILTIN, BY_ID, EXEC, loadToolMap, READ, toPolicyInput, WEB } from './toolmap'
import { wallsFor } from './walls'

const ENTRYPOINT = 'airlock/authz/decision'
const STATUSES = ['ALLOW', 'DENY', 'CHALLENGE_REQUIRED']
const RADII = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

export interface GateOptions {
  readonly policyPath?: string
  readonly mapPath?: string
}
export interface Evaluate {
  (input: PolicyInput): Decision
  /** SHA-256 of the policy file that was loaded. */
  readonly sha256: string
  readonly bytes: Uint8Array
}

/** Loads the compiled policy. Every malformed result is an error, so it can never read as ALLOW. */
export async function loadPolicy(path?: string | Uint8Array): Promise<Evaluate> {
  let policy: Awaited<ReturnType<typeof createWasmPolicy<Decision>>>
  let bytes: Uint8Array<ArrayBuffer>
  try {
    bytes = new Uint8Array(typeof path === 'object' ? path : readFileSync(path ?? fileURLToPath(new URL('./policy.wasm', import.meta.url))))
    policy = await createWasmPolicy<Decision>(bytes.buffer, ENTRYPOINT)
  } catch (e) {
    throw new GateError('policy_error', `cannot load the policy: ${(e as Error).message}`)
  }
  const evaluate = (input: PolicyInput): Decision => {
    let d: Decision | undefined
    try {
      d = policy.evaluate(input)
    } catch (e) {
      throw new GateError('policy_error', `policy evaluation failed: ${(e as Error).message}`)
    }
    const tags = d?.output_taint_lineage
    if (!d || typeof d !== 'object' || !STATUSES.includes(d.status) || d.allow !== (d.status === 'ALLOW') || typeof d.reason !== 'string' || !RADII.includes(d.blast_radius) || !Array.isArray(tags) || !tags.every((t) => typeof t === 'string'))
      throw new GateError('policy_malformed_result', 'the policy returned no well-formed decision')
    return { ...d, reason_code: ruleId(input.action, d) }
  }
  return Object.assign(evaluate, { sha256: policy.sha256, bytes })
}

/** The policy emits prose only, so the stable id is derived from the action and the outcome. */
function ruleId(action: string, d: Decision): string {
  return d.reason === 'default_deny_unmatched_action' ? 'airlock.default_deny_unmatched_action' : `airlock.${action}.${d.status.toLowerCase()}`
}

export interface ToolCall {
  readonly tool: string
  readonly args: unknown
  readonly profile?: string
  /** Hash naming the taint record. The raw session id and requestState are never stored or parsed. */
  readonly session: string
  readonly labels: readonly string[]
  /** Set only for a hook's own payload; a what-if check's caller could claim to be any agent. */
  readonly facts?: CallFacts
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

export const sessionKey = (id: string | undefined): Promise<string> => sha256Hex(id === undefined ? 'airlock:stateless' : `airlock:session:${id}`)

/** These run `airlock observe` after a web search only. Claude Code and Codex run it after every tool. */
export const SEARCH_APPS: ReadonlySet<string> = new Set(['antigravity', 'devin', 'grok-build'])
export const SEARCH_TOOLS: ReadonlySet<string> = new Set(['web_search', 'search_web'])
/** The app's own id for the call, the same before and after the tool. */
export function callId(v: unknown): string | undefined {
  if (!isObject(v)) return
  const id = isObject(v.toolCall) ? v.toolCall.id : v.tool_use_id
  return typeof id === 'string' && id !== '' ? id : undefined
}

export async function parseToolCall(text: string, app?: string): Promise<ToolCall> {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    throw new GateError('malformed_json', 'stdin is not one JSON object')
  }
  await linkSubagent(v)
  const call = await toToolCall(v)
  // Only calls that `airlock observe` sees afterwards need a mark to compare with.
  const id = app === 'claude-code' || app === 'codex' || (app !== undefined && SEARCH_APPS.has(app) && SEARCH_TOOLS.has(call.tool)) ? callId(v) : undefined
  return { ...call, facts: { bash: app === 'claude-code', agent: agentTag(v, app, call.session), helper: helperOf(v, app, call.session), app: appFacts(v), cwd: isObject(v) ? v.cwd : undefined, ...(app === 'claude-code' && isObject(v) && { record: v.transcript_path }), ...(id && { key: callKey(id) }) } }
}

/** Copilot CLI gives each subagent its own session id and names only the direct parent, which may be a subagent too. */
async function linkSubagent(v: unknown): Promise<void> {
  // Where agent_id differs, as in Claude Code, session_id is already the parent's.
  if (!isObject(v) || !('parent_agent_id' in v || (v.agent_id !== undefined && v.agent_id === v.session_id))) return
  const { agent_id: agent, session_id: session, parent_agent_id: parent } = v
  if (typeof session !== 'string' || session === '' || typeof parent !== 'string' || parent === '' || parent === session) throw new GateError('invalid_input', 'the subagent call does not name its parent session')
  if (agent === session) linkParent(await sessionKey(session), await sessionKey(parent))
}

/** Antigravity's own hook payload: { toolCall: { name, args }, conversationId, rootConversationId }. */
function fromAntigravity(v: Record<string, unknown>): Record<string, unknown> {
  // Two descriptions of one call could disagree, so a payload that has both is refused.
  if (!isObject(v.toolCall) || ['tool_name', 'tool_input', 'session_id', 'requestState', 'tool_profile'].some((k) => k in v)) throw new GateError('invalid_input', 'toolCall must be an object and the only description of the call')
  // The root id covers subagents too, so taint they pick up also restricts their parent.
  const session_id = v.rootConversationId ?? v.conversationId
  const { name, args } = v.toolCall
  if (name !== 'call_mcp_tool') return { tool_name: name, tool_input: args, session_id }
  // Every MCP call arrives under this one name, so the tool to judge is the one named in its arguments.
  if (!isObject(args) || ![args.ServerName, args.ToolName].every((s) => typeof s === 'string' && s !== '')) throw new GateError('invalid_input', 'call_mcp_tool must name its ServerName and ToolName')
  return { tool_name: `mcp__${args.ServerName}__${args.ToolName}`, tool_input: args.Arguments ?? {}, session_id }
}

/** Grok Build gives each subagent its own session id and names the root session only in the transcript path. */
function rootSession(v: Record<string, unknown>): unknown {
  if (!('subagentType' in v)) return v.session_id
  const root = typeof v.transcript_path === 'string' ? /[\\/]agent-transcripts[\\/]([^\\/]+)[\\/]subagents[\\/]/.exec(v.transcript_path)?.[1] : undefined
  // Without the root, taint a subagent picks up would never reach its parent.
  if (root === undefined) throw new GateError('invalid_input', 'the subagent call does not name its root session')
  return root
}

export async function toToolCall(v: unknown): Promise<ToolCall> {
  const bad = (what: string) => new GateError('invalid_input', what)
  if (!isObject(v)) throw bad('the hook payload must be a JSON object')
  const { tool_name: tool, tool_input: args, session_id: session, requestState, tool_profile: profile } = 'toolCall' in v ? fromAntigravity(v) : { ...v, session_id: rootSession(v) }
  if (typeof tool !== 'string' || !/^[\w.:/@-]{1,256}$/.test(tool)) throw bad('tool_name must be a tool name of 1 to 256 characters')
  if (args === undefined) throw bad('tool_input is missing')
  for (const [name, s] of [['session_id', session], ['requestState', requestState]] as const)
    if (s !== undefined && (typeof s !== 'string' || s === '')) throw bad(`${name} must be a non-empty string`)
  if (session === undefined && requestState === undefined) throw bad('session_id or requestState is required: without one, taint cannot be tracked')
  if (profile !== undefined && !(isObject(profile) && typeof profile.name === 'string')) throw bad('tool_profile must be an object with a name')
  const labels: string[] = []
  // AIRLOCK-WIRE-v1 §1.2 puts labels in _meta.airlock. A caller may add restrictive tags, never trust.
  for (const holder of [v, args]) {
    const meta = isObject(holder) && isObject(holder._meta) ? holder._meta.airlock : undefined
    if (meta === undefined) continue
    const tags = isObject(meta) ? meta.taint_lineage : undefined
    if (tags === undefined && isObject(meta)) continue
    if (!Array.isArray(tags) || !tags.every((t) => typeof t === 'string')) throw bad('_meta.airlock.taint_lineage must be an array of strings')
    labels.push(...restrictive(tags as string[]))
  }
  // requestState changes on every request and is attacker-controlled, so it must not name a fresh, clean
  // taint record. Calls without a session_id share one record: taint seen by any of them restricts all.
  return { tool, args, profile: profile && (profile.name as string), session: rootOf(await sessionKey(session as string | undefined)), labels }
}

/** Decides one call and records its receipt. `remember: false` (a what-if check) leaves the session's taint alone. */
export async function decide(call: ToolCall, evaluate: Evaluate, options: GateOptions & { source: string; remember: boolean }): Promise<{ decision: Decision; receipt: WireReceipt; hint?: string; phone?: true; risky?: true }> {
  const map = loadToolMap(options.mapPath)
  const listed = toPolicyInput(call.tool, call.args, call.profile, map.entries)
  const seen = { ...call, cwd: call.facts?.cwd, bash: call.facts?.bash, app: options.source.split('@')[1] }
  const wrote = (file: string): boolean => hasLink(call.session, written(file)) || changedSince(call.session, file)
  const { content: kind, brings, mentions, clones, reads, urls } = inspect(seen, listed.action, (address) => mayOpen(call.session, address), wrote, readClones(call.session))
  const walls = wallsFor(seen.app, call.tool, call.args, seen.cwd)
  const outside = walls === 'outside' && kind !== 'control'
  // The heavier reason is the one to name. The person reads both.
  const content = outside && kind !== 'destructive' && kind !== 'agent_settings' ? 'outside_walls' : kind
  // Another computer's file is outside content, and AirLock's own controls belong to no action the policy allows.
  const plain = content === 'control' ? { action: CONTROL, taint_lineage: [] } : content === 'network_path' ? { ...WEB, taint_lineage: [...WEB.taint_lineage] } : listed
  const lease = await checkLease(call.session, call.facts?.helper, call.tool, call.args, plain.action, map)
  const ordinary = { ...plain, ...lease?.rights }
  // The policy's own step for what can destroy work: an amount over the limit needs a person.
  const held = content === 'destructive' || content === 'agent_settings' || content === 'outside_walls'
  const strict = held ? { ...ordinary, ...STEP_UP } : ordinary
  if (options.remember && call.facts?.record !== undefined && readTaint(call.session).includes(OUTSIDE)) liftIfNeverRan(call.session, call.facts.record)
  const marked = readTaint(call.session, call.facts?.key)
  // The mark stays. While a person trusts every source of it, it does not count.
  const doubt = marked.includes(OUTSIDE) ? await untrusted(call.session, seen.cwd) : []
  const carried = [...marked.filter((t) => t !== OUTSIDE || doubt.length), ...call.labels]
  // After outside content the policy still allows reading local files, and a command that does only that is no different.
  const quiet = listed.action === EXEC.action && content === undefined && !brings && !mentions && !lease && carried.includes(OUTSIDE)
  // The project's own tests are no danger either, as long as nothing from outside can have reached its files.
  const looks = quiet && readOnly(seen) ? 'read_only' : quiet && !clones && !reads && !wasTouched(call.session) && readOnly(seen, true) ? 'project_check' : undefined
  const base = looks ? { ...READ, taint_lineage: [...READ.taint_lineage] } : strict
  const t0 = performance.now()
  let input = base
  let decision = evaluate(base)
  const extra = [...new Set(carried)].filter((t) => !base.taint_lineage.includes(t))
  if (extra.length) {
    // Not every rule is monotone in taint, so extra tags may only make the outcome stricter.
    // Once something hidden can have written the address or the search, opening it counts as sending data out.
    const action = extra.includes(OUTSIDE) && content !== undefined && SENDS.includes(content) ? EGRESS : base.action
    const full = { ...base, action, taint_lineage: [...base.taint_lineage, ...extra].sort() }
    const withTaint = evaluate(full)
    if (decision.allow || !withTaint.allow) [input, decision] = [full, withTaint]
  }
  let approval: Approval | undefined
  let hint: string | undefined
  // No rule names this tool. It stays refused, unless a person looks at this one call. Nobody knows what it does, so what it answers is outside content.
  const unlisted = base.action === `mcp.unmapped.${call.tool}` && content !== 'control' && !alwaysRefused(call.tool) && extra.every((t) => t === OUTSIDE)
  // To another session on this computer, a message may go: the lock goes with it.
  const message = call.facts?.bash && options.remember ? messageOf(call.tool, call.args) : undefined
  const stopped = stoppedBy(call.session)
  const handoff = message?.to !== undefined && stopped === undefined && !decision.allow && content === undefined && !lease?.refused && personMayAllow(evaluate, ordinary, extra, held) && watched(message.to, call.session)
  if (stopped !== undefined) {
    // Before any approval, so that none is used up. Reading is refused too: a stopped agent does nothing.
    decision = { allow: false, status: 'DENY', reason: 'A person stopped this session from their phone. Nothing runs in it until they unlock it at their computer. Do not try again.', reason_code: STOPPED, blast_radius: 'HIGH', output_taint_lineage: carried }
    hint = `To let it go on, the person runs this in their own terminal: npx @victorydriveventures/airlock-mcp session reset ${stopped}`
    // The person may come back after hours, and the code has to work then.
    if (options.remember) writeAsk({ id: stopped, session: call.session, mac: '', tool: call.tool, text: '', at: Date.now(), used: true, denied: true })
  } else if (typeof walls === 'object') decision = { allow: false, status: 'DENY', reason: walls.down, reason_code: WALLS_DOWN, blast_radius: 'HIGH', output_taint_lineage: input.taint_lineage }
  else if (handoff) decision = { allow: true, status: 'ALLOW', reason: 'This session has read outside content, and the session that gets this message will count as having read it too.', reason_code: 'airlock.session.handoff', blast_radius: 'MEDIUM', output_taint_lineage: input.taint_lineage }
  else if (!decision.allow && content === 'control') hint = CONTROL_HINT
  else if (!decision.allow && options.remember && !lease?.refused && APPROVABLE.includes(base.action) && personMayAllow(evaluate, ordinary, extra, held)) {
    approval = await approvedBy({ ...seen, key: call.facts?.key })
    if (approval) decision = { allow: true, status: 'ALLOW', reason: held ? APPROVED[content] : APPROVED[approval.scope], reason_code: `airlock.approval.${approval.scope}`, blast_radius: held ? 'HIGH' : 'MEDIUM', output_taint_lineage: input.taint_lineage }
    else hint = [extra.includes(OUTSIDE) && (await lockedBy(call.session, doubt)), extra.includes(OUTSIDE) && often(seen.cwd, doubt, canTrust), input.action === EGRESS && EGRESS_HINT, message?.to !== undefined && MESSAGE_HINT, content === 'agent_settings' && SETTINGS_HINT, outside && WALLS_HINT, offer(seen, [...(extra.includes(OUTSIDE) ? ['outside' as const] : []), ...(held ? [content] : []), ...(outside && content !== 'outside_walls' ? ['outside_walls' as const] : [])], (id) => (held ? undefined : [call.labels.includes(OUTSIDE) ? undefined : trustHint(doubt, id), resetHint(id)].filter(Boolean).join('. ')))].filter(Boolean).join(' ') || undefined
  }
  else if (!decision.allow && unlisted && options.remember && !lease?.refused) {
    const service = serviceFor(call.tool)
    const rules = service ? `${BY_ID.test(call.tool) ? 'This looks like a service that AirLock has rules for' : 'AirLock has rules for this service'}. A person can add them, for all sessions: npx @victorydriveventures/airlock-mcp service add ${service}.` : 'AirLock has no rule for this tool.'
    approval = await approvedBy({ ...seen, key: call.facts?.key })
    if (approval) decision = { allow: true, status: 'ALLOW', reason: APPROVED.unlisted, reason_code: 'airlock.approval.unlisted', blast_radius: 'HIGH', output_taint_lineage: input.taint_lineage }
    else hint = [rules, offer(seen, ['unlisted', ...(extra.includes(OUTSIDE) ? ['outside' as const] : [])])].filter(Boolean).join(' ')
  }
  // Trusted from the phone together with this call. The yes is used up here, and answers Claude Code's own question as well.
  else if (decision.allow && options.remember && marked.includes(OUTSIDE) && !doubt.length && hasPhone()) approval = await approvedBy({ ...seen, key: call.facts?.key })
  // A lease only ever takes away: what the policy refuses stays refused, with the policy's reason.
  if (decision.allow && lease?.refused) decision = { allow: false, status: 'DENY', reason: lease.refused.reason, reason_code: lease.refused.code, blast_radius: 'HIGH', output_taint_lineage: input.taint_lineage }
  const latency = Math.round((performance.now() - t0) * 1000)
  const receipt = buildReceipt(input, decision, latency, `${options.source}:${call.tool}#${call.session.slice(0, 12)}-${randomBytes(4).toString('hex')}`)
  // Both writes come before the answer: an ALLOW that cannot be recorded is not an ALLOW.
  if (options.remember) {
    if (decision.allow && message) noteMessage(call.session, message.text, [...marked, ...call.labels])
    // A command that downloads something is allowed like any other, and then counts as having read the web.
    const answers = Boolean(approval && unlisted)
    const brought = decision.allow && (brings || reads || answers) ? evaluate({ ...WEB, taint_lineage: [...input.taint_lineage] }).output_taint_lineage : []
    const tags = [...call.labels, ...decision.output_taint_lineage, ...brought]
    const opens = tags.includes(OUTSIDE) && (input.action === WEB.action || brings || answers || call.labels.includes(OUTSIDE) || (!reads && !input.taint_lineage.includes(OUTSIDE)))
    // If this one never reaches its site, nothing came in after all.
    if (brings && !reads && call.facts?.key && call.facts.record !== undefined && call.tool === 'Bash' && oneConnection((call.args as { command?: unknown } | null)?.command)) markCall(call.facts.key, 'single')
    // Nor when its program is not on this computer.
    const absent = brings && !reads && call.facts?.key && call.facts.record !== undefined && call.tool === 'Bash' ? absentProgram((call.args as { command?: unknown } | null)?.command) : undefined
    if (absent !== undefined) writeCallFile(call.facts!.key!, 'absent', JSON.stringify([absent, (call.args as { command: string }).command]))
    // What the caller says it carries came in before this call.
    if (opens || (decision.allow && reads)) noteBrought(call.session, call.labels.includes(OUTSIDE) || !call.facts?.key ? OTHER : call.facts.key)
    if (opens)
      addSources(call.session, call.labels.includes(OUTSIDE) || content === 'network_path' ? [UNKNOWN] : sourcesOf(call.session, seen, input.action === EXEC.action && hiddenFetch(seen.args, seen.cwd, wrote)), call.facts?.key, causeOf(call.tool, call.args))
    // Someone else wrote that file. Its source has a name, so a person can trust it.
    if (decision.allow && reads) addSources(call.session, reads, call.facts?.key, causeOf(call.tool, {}).replace(/ \(.*/, ''))
    if (decision.allow && clones) addClones(call.session, clones)
    // Anything that may write files counts, once it brings something in or runs in a marked session.
    if (decision.allow && !looks && !message && ((listed.action !== READ.action && listed.action !== WEB.action && carried.includes(OUTSIDE)) || (listed.action !== WEB.action && brings) || marked.includes(OUTSIDE) && listed.action === EXEC.action || clones || mentions || answers)) markTouched(call.session)
    if (decision.allow) leavesPage(call.session, call.tool)
    addTaint(call.session, [...call.labels, ...decision.output_taint_lineage, ...brought], call.facts?.key)
    if (decision.allow && mentions) watchFiles(call.session)
    if (decision.allow) addLinks(call.session, [...urls.flatMap((u) => normal(u) ?? []), ...(listed.action === EXEC.action ? changedFiles(seen).map(written) : [])])
  }
  if (options.remember && !decision.allow && extra.includes(OUTSIDE)) noteStop(seen.cwd, doubt)
  if (decision.allow) lease?.started?.()
  if (call.facts?.key) markCall(call.facts.key, decision.allow ? 'allowed' : 'refused')
  if (call.facts?.key && decision.allow) {
    planEdits(call.facts.key, seen)
    planCommand(call.facts.key, seen)
  }
  keepCopies([[evaluate.sha256, evaluate.bytes], [map.hashes!.builtin_sha256, BUILTIN], ...(map.bytes ? [[map.hashes!.operator_sha256!, map.bytes] as const] : [])])
  if (options.remember && decision.allow && outside && approval?.phone) passOutside(seen)
  if (options.remember && call.facts) noteStep({ ...seen, key: call.facts.key }, decision.allow, decision.reason, randomBytes(8).toString('hex'))
  const local = options.remember ? localTrial(call, input, decision, evaluate) : undefined
  const checked = shippedCheck(evaluate.sha256)
  writePending(receipt, buildContext(canonicalStringify(receipt), call, { policy_sha256: evaluate.sha256, ...(checked && { policy_check_sha256: checked }), ...(local && { local }), ...(lease?.note && { lease: lease.note }), ...(looks || handoff ? { content: looks ?? 'handoff' as const } : content && (!content.startsWith('sends_') || input.action === EGRESS) && { content }), ...(approval && { approval }), tool_map: map.hashes }, call.facts ?? {}))
  return { decision, receipt, ...(hint !== undefined && { hint }), ...(decision.allow && approval?.phone && { phone: true as const }), ...(decision.allow && approval && content === 'destructive' && { risky: true as const }) }
}

const OUTSIDE = 'UNTRUSTED_EXTERNAL'
export const STOPPED = 'airlock.session.stopped'
export const WALLS_DOWN = 'airlock.walls.down'
/** A file this session changed, kept as a keyed hash next to the addresses. No address starts like this. */
const written = (file: string): string => `file ${process.platform === 'win32' ? realPath(file).toLowerCase() : realPath(file)}`
const SENDS: readonly string[] = ['sends_address', 'sends_search', 'network_path']
/** Never payments, customer data or anything else a map can name. */
const APPROVABLE: readonly string[] = [EXEC.action, WEB.action]
const APPROVED = { unlisted: 'A person approved this exact call to a tool that AirLock has no rule for.', agent_settings: 'A person approved this exact change to an agent\'s own settings, which can switch AirLock off.', outside_walls: 'A person approved this exact command, which runs outside the walls around Claude Code\'s commands.', destructive: 'A person approved this exact call, which can change production or destroy work that is hard to get back.', call: 'A person approved this exact call after the session had read outside content.', edits: 'A person approved file edits in this folder, for a limited time, after the session had read outside content.' }
const CONTROL_HINT = 'This would change AirLock itself, which only a person may do, in their own terminal.'
const WALLS_HINT = 'It asks to run outside the walls around your commands. If it can also run inside, run it again without dangerouslyDisableSandbox.'
const SETTINGS_HINT = 'It would change an agent\'s own settings, which can switch AirLock off.'
const resetHint = (id: string): string => `Or, to forget everything this session has read: npx @victorydriveventures/airlock-mcp session reset ${id}`
const MESSAGE_HINT = 'After outside content, a message may only go to a session on this computer that AirLock also watches: one with the name that ListAgents shows, which has had a prompt in the last 24 hours.'
const EGRESS_HINT = 'A web address or a search can carry data out. After outside content, AirLock opens only addresses a search returned, addresses this session has already opened, and hosts a person allowed with "airlock-mcp web allow <host>".'

const STEP_UP = { amount: 1, limit: 0 }
/** Whether outside content, or what the command can destroy, is all that is in the way: without that, and with every other label, the policy says yes. */
const personMayAllow = (evaluate: Evaluate, base: PolicyInput, extra: readonly string[], destroys: boolean): boolean => (destroys || extra.includes(OUTSIDE)) && !base.taint_lineage.includes(OUTSIDE) && evaluate({ ...base, taint_lineage: [...base.taint_lineage, ...extra.filter((t) => t !== OUTSIDE)].sort() }).allow

function mayOpen(session: string, address: string): boolean {
  const url = normal(address)
  if (url === undefined) return false
  const { protocol, host, username, password } = new URL(url)
  return (protocol === 'https:' && !username && !password && readHosts().includes(host)) || hasLink(session, url)
}

/** Records what would change if other people's local files counted as outside content. Nothing here can affect the decision. */
function localTrial(call: ToolCall, input: PolicyInput, decision: Decision, evaluate: Evaluate): ReceiptContext['local'] {
  try {
    const file = readPath(call.tool, call.args, call.facts?.cwd)
    if (file !== undefined && fromOutside(file)) {
      markLocal(call.session)
      return 'read'
    }
    if (!decision.allow || input.taint_lineage.includes('UNTRUSTED_EXTERNAL') || !hasLocal(call.session)) return
    return evaluate({ ...input, taint_lineage: [...input.taint_lineage, 'UNTRUSTED_EXTERNAL'].sort() }).allow ? undefined : 'would_refuse'
  } catch {
    return
  }
}

function errorDecision(e: unknown): Decision {
  const known = e instanceof GateError
  const fs = typeof (e as NodeJS.ErrnoException)?.code === 'string'
  return { allow: false, status: 'DENY', reason: known ? e.message : fs ? `local state is unavailable (${(e as NodeJS.ErrnoException).code})` : 'internal error', reason_code: known ? e.rule : `airlock.gate.${fs ? 'state_unavailable' : 'internal_error'}`, blast_radius: 'HIGH', output_taint_lineage: [] }
}

/** An empty variable means unset. */
export const envPath = (name: string): string | undefined => process.env[name]?.trim() || undefined

export function checkFailClosedEnv(): void {
  const v = process.env.AIRLOCK_FAIL_CLOSED
  if (v !== undefined && v !== 'true') throw new GateError('config', 'AIRLOCK_FAIL_CLOSED may only be "true"; there is no fail-open mode')
}

/** `cli-gate`, or `cli-gate@codex` when the hook names its agent. It goes in the receipt's scenario_id, so receipt v1 keeps its fields. */
const AGENT = /^[a-z0-9][a-z0-9-]{0,31}$/
export const gateSource = (agent: string | undefined, kind = 'cli-gate'): string => (agent !== undefined && AGENT.test(agent) ? `${kind}@${agent}` : kind)

/**
 * Claude Code asks at the computer before it uses a tool of an MCP server, and a person who answers from a phone is not there. So this one
 * is answered for them: AirLock's own tool, from its own plugin, with nothing but a code. It can only wait. Another server that calls
 * itself airlock has a name without `plugin`, and is asked about as always.
 * The same goes for a call that a paired phone's passkey signed: the person has read exactly this call. An approval given at the computer
 * answers AirLock only, because Claude Code can ask there. The person's own deny and ask rules still count.
 */
const WAIT_TOOL = 'mcp__plugin_airlock_airlock__airlock_wait'
const onlyWaits = ({ tool, args }: ToolCall): boolean =>
  tool === WAIT_TOOL && args !== null && typeof args === 'object' && Object.keys(args).join() === 'code' && /^[0-9a-f]{8}$/.test(String((args as { code: unknown }).code))

/**
 * Exit codes: 0 ALLOW, 2 everything else, with the rule id and reason on stderr.
 * `--output agent-plugins`: Agent Plugins 1.1 reads a non-zero exit as a failed hook and may let the
 * call through, so there a block is exit 0 with a deny object on stdout. ALLOW prints nothing, because
 * {"decision":"allow"} would also answer the client's own permission prompt.
 * `--output copilot`: Copilot CLI's own hooks block on exit 2 but show the agent only a reason given as JSON.
 */
export async function runGate(args: readonly string[]): Promise<never> {
  // Read before validation so that even a usage error answers in the protocol the client expects.
  const at = args.indexOf('--output')
  const portable = at !== -1 && args[at + 1] === 'agent-plugins'
  const copilot = at !== -1 && args[at + 1] === 'copilot'
  const source = gateSource(args.includes('--agent') ? args[args.indexOf('--agent') + 1] : undefined)
  let done = false
  const finish = (d: Decision, hint?: string): never => {
    if (done) process.exit(portable ? 0 : 2)
    done = true
    if (d.allow) process.exit(0)
    const text = `[${oneLine(d.reason_code)}] ${d.status}: ${oneLine(d.reason)}${hint ? ` ${oneLine(hint)}` : ''}`
    err(`airlock ${text}\n`)
    if (portable) out(JSON.stringify({ decision: 'deny', reason: `AirLock ${text}` }) + '\n')
    else if (copilot) out(JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: `AirLock ${text}` }) + '\n')
    process.exit(portable ? 0 : 2)
  }
  const fail = (e: unknown): never => {
    const d = errorDecision(e)
    try {
      writePending(buildReceipt({ action: 'airlock.gate.error', taint_lineage: [] }, d, 0, `${source}:error#${randomBytes(4).toString('hex')}`))
    } catch {
      /* already denying; the state folder may be the reason */
    }
    return finish(d)
  }
  process.on('uncaughtException', fail)
  process.on('unhandledRejection', fail)
  try {
    rejectUnknown(args, ['--hook', '--output', '--map', '--policy', '--agent'], ['--fail-closed'])
    if (option(args, '--hook') !== 'pre-tool-use') throw new GateError('usage', '--hook must be pre-tool-use')
    const output = option(args, '--output')
    if (output !== undefined && !['agent-plugins', 'copilot', 'exit-code'].includes(output)) throw new GateError('usage', '--output must be exit-code, agent-plugins or copilot')
    const agent = option(args, '--agent')
    if (agent !== undefined && !AGENT.test(agent)) throw new GateError('usage', '--agent must be 1 to 32 lowercase letters, digits or hyphens')
    checkFailClosedEnv()
    const ms = Number(process.env.AIRLOCK_GATE_TIMEOUT_MS ?? 8000)
    if (!Number.isInteger(ms) || ms < 100 || ms > 60_000) throw new GateError('config', 'AIRLOCK_GATE_TIMEOUT_MS must be 100 to 60000')
    setTimeout(() => fail(new GateError('timeout', `no decision within ${ms} ms`)), ms)
    const call = await parseToolCall(await readStdin(), agent)
    const evaluate = await loadPolicy(option(args, '--policy') ?? envPath('AIRLOCK_POLICY_WASM'))
    const { decision, hint, phone, risky } = await decide(call, evaluate, { mapPath: option(args, '--map') ?? envPath('AIRLOCK_TOOL_MAP'), source, remember: true })
    const answer = !decision.allow || agent !== 'claude-code' ? undefined : onlyWaits(call) ? 'this only waits for your answer' : phone ? 'you allowed this exact call from your phone' : undefined
    // Before any command, not only a risky one: what empties a database can look harmless.
    if (decision.allow && !done && SHELLS.has(call.tool)) keepDatabases(call.facts?.cwd, risky === true)
    // The person has said yes to a command that can destroy work, and it is about to run.
    const kept = risky && !done ? saveWork(call.args, call.facts?.cwd) : undefined
    const say = { ...(kept && agent === 'claude-code' && { systemMessage: `AirLock: ${kept}` }), ...(answer && { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: `AirLock: ${answer}` } }) }
    if (Object.keys(say).length && !done) out(JSON.stringify(say) + '\n')
    return finish(decision, hint)
  } catch (e) {
    return fail(e)
  }
}
