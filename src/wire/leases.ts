// SPDX-License-Identifier: Apache-2.0
// AIRLOCK-WIRE-v2.7 non-escalating capability leases. A lease grants actions on resources
// until expires_at for at most max_uses uses; a delegated child may only narrow its parent
// (actions, resources, expiry, uses) and sits exactly one level deeper. Revoking a lease
// revokes every descendant. Use budgets are shared down the tree: delegating a child reserves
// its max_uses from what the parent has left, so a subtree never uses more than its root's
// max_uses (reservations are not refunded on revocation). Rego:
// policies/primitives/capability_leases.rego.

import { canonicalStringify, sha256Hex } from '@airlock/tarmac'

export const LEASE_DECISION_ENTRYPOINT = 'airlock/leases/decision'

export interface CapabilityLease {
  v: 1
  lease_id: string
  holder: string
  actions: string[]
  resources: string[]
  /** Epoch seconds. */
  expires_at: number
  max_uses: number
  delegation_depth: number
  parent_lease_hash: string | null
}

export type LeaseReason =
  | 'lease_malformed'
  | 'lease_revoked'
  | 'lease_parent_missing'
  | 'lease_depth_exceeded'
  | 'lease_root_has_depth'
  | 'lease_action_escalation'
  | 'lease_resource_escalation'
  | 'lease_expiry_escalation'
  | 'lease_uses_escalation'
  | 'lease_budget_exceeded'
  | 'lease_expired'
  | 'lease_exhausted'
  | 'lease_action_not_granted'
  | 'lease_resource_not_granted'
  | 'lease_ok'

export interface LeaseDecision {
  allow: boolean
  status: 'ALLOW' | 'DENY'
  reason_code: LeaseReason
}

/** Host state carried with a lease: uses so far, and max_uses reserved by its children. */
export type LeaseWithState = CapabilityLease & { uses: number; reserved: number }

export interface LeaseInput {
  lease: LeaseWithState | null
  parent: LeaseWithState | null
  /** True when the lease is being admitted (issue or delegate), false when it is used. */
  admission: boolean
  parent_hash: string | null
  revoked_chain: boolean
  max_depth: number
  now: number
  request: { action: string; resource: string }
}

export const leaseHash = (lease: CapabilityLease): Promise<string> => sha256Hex(canonicalStringify(lease))

const obj = (v: unknown): Record<string, unknown> | null => (v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null)
const num = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
function strSet(v: unknown): Set<string> | null {
  if (!Array.isArray(v) || v.length === 0) return null
  if (!v.every((x) => typeof x === 'string' && x !== '' && !x.includes('*'))) return null
  return new Set(v as string[])
}
function wellFormed(l: Record<string, unknown> | null): boolean {
  return !!l && !!strSet(l.actions) && !!strSet(l.resources) && num(l.expires_at) && num(l.max_uses) && l.max_uses >= 1 && num(l.delegation_depth) && l.delegation_depth >= 0 && num(l.uses) && l.uses >= 0 && num(l.reserved) && l.reserved >= 0
}

/** TS mirror of capability_leases.rego (same order, same codes). */
export function decideLease(input: unknown): LeaseDecision {
  const deny = (reason_code: LeaseReason): LeaseDecision => ({ allow: false, status: 'DENY', reason_code })
  const i = obj(input) ?? {}
  const l = obj(i.lease)
  const p = obj(i.parent)
  if (!wellFormed(l) || !l) return deny('lease_malformed')
  if (!num(i.now)) return deny('lease_malformed')
  if (typeof i.admission !== 'boolean') return deny('lease_malformed')
  if (i.revoked_chain !== false) return deny('lease_revoked')
  const isChild = l.parent_lease_hash !== null && l.parent_lease_hash !== undefined
  if (isChild && (!wellFormed(p) || !p)) return deny('lease_parent_missing')
  if (isChild && l.parent_lease_hash !== i.parent_hash) return deny('lease_parent_missing')
  const maxDepth = num(i.max_depth) ? i.max_depth : 0
  const depth = l.delegation_depth as number
  if (depth > maxDepth) return deny('lease_depth_exceeded')
  if (isChild && depth !== (p!.delegation_depth as number) + 1) return deny('lease_depth_exceeded')
  if (!isChild && depth !== 0) return deny('lease_root_has_depth')
  const la = strSet(l.actions)!
  const lr = strSet(l.resources)!
  if (isChild) {
    const pa = strSet(p!.actions)!
    const pr = strSet(p!.resources)!
    if ([...la].some((a) => !pa.has(a))) return deny('lease_action_escalation')
    if ([...lr].some((r) => !pr.has(r))) return deny('lease_resource_escalation')
    if ((l.expires_at as number) > (p!.expires_at as number)) return deny('lease_expiry_escalation')
    if ((l.max_uses as number) > (p!.max_uses as number)) return deny('lease_uses_escalation')
    if (i.admission === true && (l.max_uses as number) > (p!.max_uses as number) - (p!.uses as number) - (p!.reserved as number)) return deny('lease_budget_exceeded')
  }
  if (i.now >= (l.expires_at as number)) return deny('lease_expired')
  if ((l.uses as number) + (l.reserved as number) >= (l.max_uses as number)) return deny('lease_exhausted')
  const req = obj(i.request) ?? {}
  if (typeof req.action !== 'string' || !la.has(req.action)) return deny('lease_action_not_granted')
  if (typeof req.resource !== 'string' || !lr.has(req.resource)) return deny('lease_resource_not_granted')
  return { allow: true, status: 'ALLOW', reason_code: 'lease_ok' }
}

export class LeaseError extends Error {
  readonly code: LeaseReason
  constructor(code: LeaseReason) {
    super(`lease refused: ${code}`)
    this.code = code
  }
}

/**
 * In-memory lease registry: issue roots, delegate narrower children, consume uses, and
 * cascade revocation. The decision is always the policy's (the Rego, or this TS mirror);
 * the manager only keeps the lineage, use counts and the revocation set.
 */
export class CapabilityLeaseManager {
  readonly #leases = new Map<string, CapabilityLease>()
  readonly #uses = new Map<string, number>()
  readonly #reserved = new Map<string, number>()
  readonly #children = new Map<string, Set<string>>()
  readonly #revoked = new Set<string>()
  readonly #maxDepth: number
  readonly #now: () => number
  readonly #decide: (input: LeaseInput) => LeaseDecision

  constructor(options: { maxDepth: number; nowSec?: () => number; decide?: (input: LeaseInput) => LeaseDecision }) {
    this.#maxDepth = options.maxDepth
    this.#now = options.nowSec ?? (() => Math.floor(Date.now() / 1000))
    this.#decide = options.decide ?? decideLease
  }

  async issue(l: Omit<CapabilityLease, 'v' | 'delegation_depth' | 'parent_lease_hash'>): Promise<{ lease: CapabilityLease; hash: string }> {
    const lease: CapabilityLease = { v: 1, ...l, actions: [...l.actions].sort(), resources: [...l.resources].sort(), delegation_depth: 0, parent_lease_hash: null }
    return this.#admit(lease, null)
  }

  async delegate(parentHash: string, l: Omit<CapabilityLease, 'v' | 'delegation_depth' | 'parent_lease_hash'>): Promise<{ lease: CapabilityLease; hash: string }> {
    const parent = this.#leases.get(parentHash)
    if (!parent) throw new LeaseError('lease_parent_missing')
    const lease: CapabilityLease = { v: 1, ...l, actions: [...l.actions].sort(), resources: [...l.resources].sort(), delegation_depth: parent.delegation_depth + 1, parent_lease_hash: parentHash }
    return this.#admit(lease, parentHash)
  }

  /** The policy input for a request under a lease (unknown hash -> lease null -> malformed). */
  input(hash: string, request: { action: string; resource: string }): LeaseInput {
    const lease = this.#leases.get(hash) ?? null
    const ph = lease?.parent_lease_hash ?? null
    const parent = ph ? (this.#leases.get(ph) ?? null) : null
    return {
      lease: lease ? this.#withState(hash, lease) : null,
      parent: parent && ph ? this.#withState(ph, parent) : null,
      parent_hash: ph,
      admission: false,
      revoked_chain: this.revokedChain(hash),
      max_depth: this.#maxDepth,
      now: this.#now(),
      request: { ...request },
    }
  }

  /** Decides and, on ALLOW, counts one use. */
  use(hash: string, request: { action: string; resource: string }): LeaseDecision {
    const d = this.#decide(this.input(hash, request))
    if (d.allow) this.#uses.set(hash, (this.#uses.get(hash) ?? 0) + 1)
    return d
  }

  /** Revokes the lease and every descendant; returns the hashes newly revoked. */
  revoke(hash: string): string[] {
    const out: string[] = []
    const stack = [hash]
    while (stack.length) {
      const h = stack.pop()!
      if (!this.#revoked.has(h)) {
        this.#revoked.add(h)
        out.push(h)
      }
      for (const c of this.#children.get(h) ?? []) stack.push(c)
    }
    return out
  }

  /** True if the lease or any ancestor is revoked, or the lease is unknown. */
  revokedChain(hash: string): boolean {
    let h: string | null = hash
    while (h) {
      if (this.#revoked.has(h)) return true
      const l = this.#leases.get(h)
      if (!l) return true
      h = l.parent_lease_hash
    }
    return false
  }

  /** Max uses this lease has left for its own use and new children. */
  remaining(hash: string): number {
    const l = this.#leases.get(hash)
    return l ? Math.max(0, l.max_uses - (this.#uses.get(hash) ?? 0) - (this.#reserved.get(hash) ?? 0)) : 0
  }

  #withState(hash: string, l: CapabilityLease): LeaseWithState {
    return { ...l, uses: this.#uses.get(hash) ?? 0, reserved: this.#reserved.get(hash) ?? 0 }
  }

  async #admit(lease: CapabilityLease, parentHash: string | null): Promise<{ lease: CapabilityLease; hash: string }> {
    const hash = await leaseHash(lease)
    // Leases are content-addressed: an identical lease is the same lease (same uses, same
    // revocation), so admitting it again returns it and reserves nothing more. Use and revoke
    // still decide on its current state.
    if (this.#leases.has(hash)) return { lease: this.#leases.get(hash)!, hash }
    // Structural admission: the same policy, asked about the lease's own first action/resource,
    // with the parent's real uses and reservations so the child must fit its remaining budget.
    const parent = parentHash ? this.#leases.get(parentHash)! : null
    const d = this.#decide({
      lease: { ...lease, uses: 0, reserved: 0 },
      parent: parent && parentHash ? this.#withState(parentHash, parent) : null,
      parent_hash: parentHash,
      admission: true,
      revoked_chain: parentHash ? this.revokedChain(parentHash) : false,
      max_depth: this.#maxDepth,
      now: this.#now(),
      request: { action: lease.actions[0] ?? '', resource: lease.resources[0] ?? '' },
    })
    if (!d.allow) throw new LeaseError(d.reason_code)
    this.#leases.set(hash, lease)
    if (parentHash) {
      this.#reserved.set(parentHash, (this.#reserved.get(parentHash) ?? 0) + lease.max_uses)
      const set = this.#children.get(parentHash) ?? new Set<string>()
      set.add(hash)
      this.#children.set(parentHash, set)
    }
    return { lease, hash }
  }
}
