// SPDX-License-Identifier: Apache-2.0
// Signed leases for helper agents (AIRLOCK-WIRE-v2 §12). A person limits a type of helper with `airlock lease limit`. On a helper's
// first call the gate signs it a lease that is never wider than its parent's, and checks each of its calls against that lease.
// Claude Code only: its hook names the helper that makes a call. It does not name the helper's parent, so where more than one
// agent could have started it, the lease gives only what all of them have.
import { randomBytes } from 'node:crypto'
import { canonicalStringify, createSigningIdentity, jwkThumbprint, signText, verifyText } from '@airlock/tarmac'
import type { ReceiptContext } from '../../../src/lib/ledger'
import { decideLease, leaseHash, type CapabilityLease, type LeaseReason } from '../../../src/wire/leases'
import { sha256 } from './context'
import { err, GateError, oneLine, out } from './io'
import { keepCopies, publishKey, readCopy, readKey, readLease, readLimits, readStarters, recordStart, writeLease, writeLimits } from './state'
import { AGENT, EXEC, knownActions, READ, REPORT, WEB, type ToolMap } from './toolmap'

const HOURS_24 = 86_400
const MAX_DEPTH = 8
/** The hook does not count uses, so every lease carries this same number. */
const USES = 1_000_000
const WORDS: Readonly<Record<string, string>> = { read: READ.action, web: WEB.action, change: EXEC.action, agents: AGENT.action }
const inWords = (actions: readonly string[]): string => actions.map((a) => Object.entries(WORDS).find(([, action]) => action === a)?.[0] ?? a).join(', ') || 'nothing'

/** Carries its parents, so it can be checked with nothing but the public keys. */
export interface SignedLease {
  lease: CapabilityLease
  kid: string
  sig: string
  parent: SignedLease | null
}
export interface Helper {
  /** `main`, or the hash that names this helper in receipts. */
  readonly tag: string
  readonly type: string | undefined
}
type Refusal = { code: string; reason: string }
export interface LeaseCheck {
  readonly refused?: Refusal
  /** For the policy's own escalation rule, when this call starts a helper. */
  readonly rights?: { parent_capabilities: string[]; requested_capabilities: string[] }
  readonly note?: ReceiptContext['lease']
  /** Runs once the call is allowed. */
  readonly started?: () => void
}

const signed = (l: Pick<SignedLease, 'lease' | 'kid'>): string => canonicalStringify({ lease: l.lease, kid: l.kid })
const state = (lease: CapabilityLease) => ({ ...lease, uses: 0, reserved: 0 })

async function judge(l: SignedLease, admission: boolean, now: number, action: string): Promise<LeaseReason> {
  const parent = l.parent
  return decideLease({ lease: state(l.lease), parent: parent && state(parent.lease), admission, parent_hash: parent && (await leaseHash(parent.lease)), revoked_chain: false, max_depth: MAX_DEPTH, now, request: { action, resource: l.lease.resources[0]! } }).reason_code
}

async function issue(session: string, holder: string, actions: readonly string[], parent: SignedLease | null): Promise<SignedLease> {
  const now = Math.floor(Date.now() / 1000)
  const lease: CapabilityLease = {
    v: 1,
    lease_id: randomBytes(16).toString('hex'),
    holder,
    actions: [...actions].sort(),
    resources: parent?.lease.resources ?? [`session:${session}`],
    expires_at: parent?.lease.expires_at ?? now + HOURS_24,
    max_uses: USES,
    delegation_depth: parent ? parent.lease.delegation_depth + 1 : 0,
    parent_lease_hash: parent && (await leaseHash(parent.lease)),
  }
  const signer = await createSigningIdentity() // The private key ends with this process.
  const body = { lease, kid: signer.kid }
  const made: SignedLease = { ...body, sig: await signText(signer, signed(body)), parent }
  const verdict = await judge(made, true, now, lease.actions[0] ?? '')
  if (verdict !== 'lease_ok') throw new GateError('lease', `no lease can be given to this helper agent (${verdict})`)
  publishKey(signer)
  writeLease(session, holder, canonicalStringify(made))
  return made
}

/** Checks every signature, and that each lease is no wider than its parent. Expiry is for the caller. */
async function verify(l: SignedLease): Promise<void> {
  for (let at: SignedLease | null = l, depth = 0; at; at = at.parent, depth++) {
    if (depth > MAX_DEPTH) throw new Error('the lease has too many parents')
    if (!/^[\w-]{43}$/.test(at.kid)) throw new Error('the lease has a malformed key id')
    const jwk = readKey(at.kid)
    if ((await jwkThumbprint(jwk)) !== at.kid || !(await verifyText(jwk, signed(at), at.sig))) throw new Error('the lease has a bad signature')
    const verdict = await judge(at, true, at.lease.expires_at - 1, at.lease.actions[0] ?? '')
    if (verdict !== 'lease_ok') throw new Error(`the lease does not fit its parent (${verdict})`)
  }
}

async function load(session: string, holder: string): Promise<SignedLease | undefined> {
  const text = readLease(session, holder)
  if (text === undefined) return
  const l = JSON.parse(text) as SignedLease
  await verify(l)
  if (l.lease.holder !== holder || l.lease.resources[0] !== `session:${session}`) throw new Error('the lease belongs to another agent')
  return l
}

/** Undefined when no type of helper is limited: then nothing here has any effect. */
export async function checkLease(session: string, helper: Helper | null | undefined, tool: string, args: unknown, action: string, map: ToolMap): Promise<LeaseCheck | undefined> {
  const limits = readLimits()
  // Reporting back is not a right that a limit can take away: without it, the helper's work is lost.
  if (!limits || helper === undefined || tool === REPORT) return
  if (helper === null) throw new GateError('lease', 'this call does not say which helper agent it comes from')
  const rootLease = async (): Promise<SignedLease> => {
    const now = await load(session, 'main')
    return now && now.lease.expires_at > Date.now() / 1000 ? now : issue(session, 'main', [...new Set([...knownActions(map), ...Object.values(limits).flat()])], null)
  }

  const limit = helper.type !== undefined && Object.hasOwn(limits, helper.type) ? limits[helper.type] : undefined
  let own: SignedLease | undefined
  if (helper.tag !== 'main') {
    own = await load(session, helper.tag)
    if (!own) {
      const starters = helper.type === undefined ? [] : readStarters(session, sha256(helper.type))
      const parents = await Promise.all(starters.map((s) => (s === 'main' ? rootLease() : load(session, s))))
      if (!parents.length || parents.some((p) => !p)) return { note: { sha256: null, refused: 'unknown_parent' }, refused: { code: 'airlock.lease.unknown_parent', reason: `AirLock has no record of which agent started this helper agent (${oneLine(helper.type ?? 'no type')})` } }
      const [parent] = (parents as SignedLease[]).sort((a, b) => a.lease.actions.length - b.lease.actions.length)
      const actions = (limit ?? parent!.lease.actions).filter((a) => parents.every((p) => p!.lease.actions.includes(a)))
      if (!actions.length) return { note: { sha256: null, refused: 'nothing_granted' }, refused: { code: 'airlock.lease.nothing_granted', reason: 'the agent that started this helper agent has none of the rights that its type is limited to' } }
      own = await issue(session, helper.tag, actions, parent!)
    }
  }
  const text = own && canonicalStringify(own)
  if (text) keepCopies([[sha256(text), text]])
  const note: ReceiptContext['lease'] = { sha256: text ? sha256(text) : null }

  if (own) {
    let verdict: string = await judge(own, false, Math.floor(Date.now() / 1000), action)
    // A limit that a person has tightened since then counts at once.
    if (verdict === 'lease_ok' && limit && !limit.includes(action)) verdict = 'lease_action_not_granted'
    if (verdict !== 'lease_ok') {
      const has = own.lease.actions.filter((a) => !limit || limit.includes(a))
      const reason = verdict === 'lease_expired' ? 'the lease of this helper agent has expired; start a new one' : `this helper agent (${oneLine(helper.type ?? '')}) may only: ${inWords(has)}. This call needs: ${inWords([action])}`
      return { refused: { code: `airlock.lease.${verdict.replace('lease_', '')}`, reason }, note: { ...note, refused: verdict } }
    }
  }
  const starts = action === AGENT.action
  // A skill can run in a helper agent of its own, and does not say which type.
  if (!starts && tool !== 'Skill') return { note }
  const asked = starts && typeof args === 'object' && args !== null ? (args as Record<string, unknown>).subagent_type : undefined
  const type = typeof asked === 'string' && asked !== '' ? asked : undefined
  const parent = (own ?? (await rootLease())).lease.actions
  const requested = type !== undefined && Object.hasOwn(limits, type) ? limits[type]! : parent
  return {
    ...(starts && { rights: { parent_capabilities: parent, requested_capabilities: [...requested] } }),
    note: starts ? { ...note, parent, requested: [...requested] } : note,
    started: () => recordStart(session, type === undefined ? 'any' : sha256(type), helper.tag),
  }
}

/** For `airlock receipt replay`: the saved lease that decided a call, checked again. */
export async function replayLease(hash: string, action: string, at: number): Promise<string> {
  const text = readCopy(hash)
  if (!text) throw new Error('the lease of this helper agent was not saved')
  const l = JSON.parse(text.toString('utf8')) as SignedLease
  await verify(l)
  return judge(l, false, at, action)
}

export async function runLease(args: readonly string[]): Promise<number> {
  const [verb, name, flag, value] = args
  try {
    if (verb === 'list' && args.length === 1) {
      const limits = Object.entries(readLimits() ?? {})
      if (!limits.length) out('No type of helper agent is limited.\n')
      for (const [type, actions] of limits) out(`${oneLine(type)}: may only ${inWords(actions)}\n`)
      return 0
    }
    if (verb === 'limit' && args.length === 4 && flag === '--can') {
      const actions = [...new Set(value!.split(',').map((w) => WORDS[w.trim()] ?? w.trim()))]
      const odd = actions.find((a) => !/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(a))
      if (odd !== undefined) throw new Error(`"${oneLine(odd)}" is not one of read, web, change, agents, or a policy action`)
      if (!/^[\w:.@/ -]{1,100}$/.test(name!)) throw new Error('that is not a type of helper agent')
      writeLimits({ ...readLimits(), [name!]: actions })
      out(`${name}: may only ${inWords(actions)}. This works in Claude Code; other agents do not tell AirLock enough.\n`)
      if (actions.includes(EXEC.action)) out('"change" includes running commands, and a command can also read, use the network or change these limits.\n')
      return 0
    }
    if (verb === 'unlimit' && args.length === 2) {
      const { [name!]: had, ...rest } = readLimits() ?? {}
      if (!had) throw new Error(`"${oneLine(name!)}" has no limit`)
      writeLimits(rest)
      out(`${oneLine(name!)}: no limit of its own now. It still gets no more than the agent that starts it.\n`)
      return 0
    }
    if (verb === 'verify' && args.length === 2 && /^[0-9a-f]{64}$/.test(name!)) {
      const text = readCopy(name!)
      if (!text) throw new Error('there is no saved lease with that hash')
      const l = JSON.parse(text.toString('utf8')) as SignedLease
      await verify(l)
      for (let at: SignedLease | null = l; at; at = at.parent) out(`${at === l ? 'Lease' : 'from '} ${at.lease.holder}: ${inWords(at.lease.actions)}, until ${new Date(at.lease.expires_at * 1000).toISOString()}\n`)
      out('Every signature is good, and no lease is wider than its parent.\n')
      return 0
    }
  } catch (e) {
    err(`airlock lease: ${(e as Error).message}\n`)
    return 1
  }
  err('airlock lease: expected: npx @victorydriveventures/airlock-mcp lease (list | limit <helper type> --can read,web,change,agents | unlimit <helper type> | verify <hash>)\n')
  return 2
}
