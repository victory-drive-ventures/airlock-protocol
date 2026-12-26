// SPDX-License-Identifier: Apache-2.0
// Quint model of AIRLOCK-WIRE-v2 §12.2 capability leases (v2.7: budgets shared by reservation).
//
// Mirrors two pieces of code, and nothing else:
//   decide            policies/primitives/capability_leases.rego (airlock/leases/decision),
//                     same order and same reason codes as the TS mirror decideLease
//   issue / delegate  CapabilityLeaseManager in src/wire/leases.ts (#admit runs the same
//   / use / revoke    decision with admission true and the parent's real uses and reservations)
//
// Not modelled (see spec/quint/README.md): canonical hashing (a slot stands for a lease
// hash; content-addressed duplicates are left out), malformed input (Rego tests + fuzzer),
// signatures, a clock that runs backwards, concurrency.
module capability_leases {
  // ---------------------------------------------------------------- bounded universe
  pure val ACTIONS = Set("read", "write")
  pure val RESOURCES = Set("a", "b")
  pure val SLOTS = 0.to(4)
  pure val MAX_DEPTH = 2
  pure val T = 6
  pure val USE_BOUNDS = 1.to(3)
  pure val NONE = -1

  type Lease = {
    actions: Set[str],
    resources: Set[str],
    expires_at: int,
    max_uses: int,
    depth: int,
    parent: int,
  }

  type Decision = { allow: bool, reason: str }

  // The last thing that happened; invariants about a single step read it.
  type Event = { kind: str, slot: int, parent: int, act: str, resource: str, decision: Decision }

  var leases: int -> Lease
  var uses: int -> int
  var revoked: Set[int]
  var now: int
  var last: Event

  // ---------------------------------------------------------------- lineage
  /// The lease and every ancestor (the walk is bounded by MAX_DEPTH + 1 hops).
  pure def chainOf(ls: int -> Lease, h: int): Set[int] =
    0.to(MAX_DEPTH + 1).fold((Set(), h), (acc, _i) =>
      if (acc._2 != NONE and ls.keys().contains(acc._2))
        (acc._1.union(Set(acc._2)), ls.get(acc._2).parent)
      else acc
    )._1

  pure def ancestorsOf(ls: int -> Lease, h: int): Set[int] = chainOf(ls, h).exclude(Set(h))

  /// revokedChain: the lease or an ancestor is revoked, or the lineage is broken.
  pure def revokedChain(ls: int -> Lease, rv: Set[int], h: int): bool = {
    val chain = chainOf(ls, h)
    val root = chain.filter(k => ls.get(k).parent == NONE)
    not(ls.keys().contains(h)) or chain.exists(k => rv.contains(k)) or root.size() != 1
  }

  /// The manager's #reserved: the max_uses of every direct child admitted under h.
  pure def reservedOf(ls: int -> Lease, h: int): int =
    ls.keys().filter(k => ls.get(k).parent == h).fold(0, (acc, k) => acc + ls.get(k).max_uses)

  pure def descendantsOf(ls: int -> Lease, h: int): Set[int] =
    ls.keys().filter(k => k != h and ancestorsOf(ls, k).contains(h))

  // ---------------------------------------------------------------- the policy
  pure def r(allow: bool, reason: str): Decision = { allow: allow, reason: reason }

  /// capability_leases.rego `decision`, clause for clause. `admission` is #admit's call: it
  /// asks about the lease's own first action and resource, so the two grant checks always
  /// pass and are skipped here, and it adds the budget check against the parent.
  pure def decide(
    l: Lease, luses: int, lres: int, hasParent: bool, p: Lease, puses: int, pres: int,
    chainRevoked: bool, t: int, a: str, res: str, admission: bool,
  ): Decision =
    if (chainRevoked) r(false, "lease_revoked")
    else if (l.depth > MAX_DEPTH) r(false, "lease_depth_exceeded")
    else if (hasParent and l.depth != p.depth + 1) r(false, "lease_depth_exceeded")
    else if (not(hasParent) and l.depth != 0) r(false, "lease_root_has_depth")
    else if (hasParent and not(l.actions.subseteq(p.actions))) r(false, "lease_action_escalation")
    else if (hasParent and not(l.resources.subseteq(p.resources))) r(false, "lease_resource_escalation")
    else if (hasParent and l.expires_at > p.expires_at) r(false, "lease_expiry_escalation")
    else if (hasParent and l.max_uses > p.max_uses) r(false, "lease_uses_escalation")
    else if (hasParent and admission and l.max_uses > p.max_uses - puses - pres) r(false, "lease_budget_exceeded")
    else if (t >= l.expires_at) r(false, "lease_expired")
    else if (luses + lres >= l.max_uses) r(false, "lease_exhausted")
    else if (not(admission) and not(l.actions.contains(a))) r(false, "lease_action_not_granted")
    else if (not(admission) and not(l.resources.contains(res))) r(false, "lease_resource_not_granted")
    else r(true, "lease_ok")

  pure val DUMMY: Lease = { actions: Set(), resources: Set(), expires_at: 0, max_uses: 0, depth: 0, parent: NONE }

  def parentOf(h: int): Lease =
    if (leases.get(h).parent != NONE) leases.get(leases.get(h).parent) else DUMMY

  /// The decision CapabilityLeaseManager.use asks for (manager.input(hash, request)).
  def decideUse(h: int, a: str, res: str): Decision =
    if (not(leases.keys().contains(h))) r(false, "lease_malformed")
    else {
      val ph = leases.get(h).parent
      val hasParent = ph != NONE
      decide(
        leases.get(h), uses.get(h), reservedOf(leases, h),
        hasParent, parentOf(h), if (hasParent) uses.get(ph) else 0, if (hasParent) reservedOf(leases, ph) else 0,
        revokedChain(leases, revoked, h), now, a, res, false,
      )
    }

  // ---------------------------------------------------------------- actions
  pure val NONEMPTY_ACTIONS = ACTIONS.powerset().exclude(Set(Set()))
  pure val NONEMPTY_RESOURCES = RESOURCES.powerset().exclude(Set(Set()))

  def ev(kind: str, slot: int, parent: int, d: Decision): Event =
    { kind: kind, slot: slot, parent: parent, act: "", resource: "", decision: d }

  action init = all {
    leases' = Map(),
    uses' = Map(),
    revoked' = Set(),
    now' = 0,
    last' = ev("init", NONE, NONE, r(true, "init")),
  }

  action admit(slot: int, l: Lease, parentSlot: int): bool = {
    val hasParent = parentSlot != NONE
    val p = if (hasParent) leases.get(parentSlot) else DUMMY
    val chainRevoked = if (hasParent) revokedChain(leases, revoked, parentSlot) else false
    val puses = if (hasParent) uses.get(parentSlot) else 0
    val pres = if (hasParent) reservedOf(leases, parentSlot) else 0
    val d = decide(l, 0, 0, hasParent, p, puses, pres, chainRevoked, now, "", "", true)
    all {
      leases' = if (d.allow) leases.put(slot, l) else leases,
      uses' = if (d.allow) uses.put(slot, 0) else uses,
      revoked' = revoked,
      now' = now,
      last' = ev(if (hasParent) "delegate" else "issue", slot, parentSlot, d),
    }
  }

  // Slots fill in order and are never freed, so the next slot is the number already used.
  def nextSlot: int = leases.keys().size()

  action issue = {
    nondet acts = NONEMPTY_ACTIONS.oneOf()
    nondet res = NONEMPTY_RESOURCES.oneOf()
    nondet exp = 1.to(T).oneOf()
    nondet mu = USE_BOUNDS.oneOf()
    all {
      nextSlot < SLOTS.size(),
      admit(nextSlot, { actions: acts, resources: res, expires_at: exp, max_uses: mu, depth: 0, parent: NONE }, NONE),
    }
  }

  /// Any delegation request a caller can make, including escalating ones.
  action delegate = all {
    nextSlot < SLOTS.size(),
    leases.keys().size() > 0,
    nondet parentSlot = leases.keys().oneOf()
    nondet acts = NONEMPTY_ACTIONS.oneOf()
    nondet res = NONEMPTY_RESOURCES.oneOf()
    nondet exp = 1.to(T).oneOf()
    nondet mu = USE_BOUNDS.oneOf()
    // The manager sets depth to parent + 1 and parent_lease_hash to the parent's hash.
    admit(nextSlot, { actions: acts, resources: res, expires_at: exp, max_uses: mu, depth: leases.get(parentSlot).depth + 1, parent: parentSlot }, parentSlot),
  }

  /// A well-behaved caller that only asks for a narrower child. It reaches the same states
  /// as `delegate`, more often, so deep lineages show up in simulation.
  action delegateNarrow = all {
    nextSlot < SLOTS.size(),
    leases.keys().size() > 0,
    nondet parentSlot = leases.keys().oneOf()
    val p = leases.get(parentSlot)
    all {
      p.expires_at > now,
      nondet acts = p.actions.powerset().exclude(Set(Set())).oneOf()
      nondet res = p.resources.powerset().exclude(Set(Set())).oneOf()
      nondet exp = (now + 1).to(p.expires_at).oneOf()
      nondet mu = 1.to(p.max_uses).oneOf()
      admit(nextSlot, { actions: acts, resources: res, expires_at: exp, max_uses: mu, depth: p.depth + 1, parent: parentSlot }, parentSlot),
    }
  }

  /// CapabilityLeaseManager.use: decide and, on ALLOW, count one use.
  action useAs(h: int, a: str, res: str): bool = {
    val d = decideUse(h, a, res)
    all {
      uses' = if (d.allow) uses.set(h, uses.get(h) + 1) else uses,
      leases' = leases,
      revoked' = revoked,
      now' = now,
      last' = { kind: "use", slot: h, parent: NONE, act: a, resource: res, decision: d },
    }
  }

  action use = all {
    leases.keys().size() > 0,
    nondet h = leases.keys().oneOf()
    nondet a = ACTIONS.oneOf()
    nondet res = RESOURCES.oneOf()
    useAs(h, a, res),
  }

  /// CapabilityLeaseManager.revoke: the lease and every descendant.
  action revokeAt(h: int): bool = all {
    leases.keys().contains(h),
    revoked' = revoked.union(Set(h)).union(descendantsOf(leases, h)),
    leases' = leases,
    uses' = uses,
    now' = now,
    last' = ev("revoke", h, NONE, r(true, "revoked")),
  }

  action revoke = all {
    leases.keys().size() > 0,
    nondet h = leases.keys().oneOf()
    revokeAt(h),
  }

  action tick = all {
    now < T,
    now' = now + 1,
    leases' = leases,
    uses' = uses,
    revoked' = revoked,
    last' = ev("tick", NONE, NONE, r(true, "tick")),
  }

  action step = any { issue, delegate, delegateNarrow, use, revoke, tick }

  // ---------------------------------------------------------------- invariants (must hold)
  def lastAllowedUse: bool = last.kind == "use" and last.decision.allow

  /// I1 A stored child never widens its parent.
  val noEscalation = leases.keys().forall(h => {
    val l = leases.get(h)
    l.parent == NONE or {
      val p = leases.get(l.parent)
      all {
        l.actions.subseteq(p.actions),
        l.resources.subseteq(p.resources),
        l.expires_at <= p.expires_at,
        l.max_uses <= p.max_uses,
      }
    }
  })

  /// I2 Roots sit at depth 0, children one level below their parent, none below MAX_DEPTH.
  val depthWellFormed = leases.keys().forall(h => {
    val l = leases.get(h)
    all {
      l.depth <= MAX_DEPTH,
      if (l.parent == NONE) l.depth == 0
      else leases.keys().contains(l.parent) and l.depth == leases.get(l.parent).depth + 1,
    }
  })

  /// I3 Revocation is closed downward.
  val revocationClosed = revoked.forall(h => descendantsOf(leases, h).subseteq(revoked))

  /// I4 No use is allowed under a revoked lease or ancestor.
  val noUseAfterRevoke = lastAllowedUse implies chainOf(leases, last.slot).forall(k => not(revoked.contains(k)))

  /// I5 No use is allowed at or after the expiry of the lease or any ancestor.
  val noUseAfterExpiry = lastAllowedUse implies chainOf(leases, last.slot).forall(k => now < leases.get(k).expires_at)

  /// I6 Per-lease bound: own uses plus what children reserved never exceed max_uses.
  val perLeaseUseBound = leases.keys().forall(h => uses.get(h) + reservedOf(leases, h) <= leases.get(h).max_uses)

  /// I7 Authority is transitive: every ancestor grants what the lease was allowed to do.
  val authorityTransitive = lastAllowedUse implies chainOf(leases, last.slot).forall(k =>
    leases.get(k).actions.contains(last.act) and leases.get(k).resources.contains(last.resource)
  )

  /// I8 No delegation from a revoked lineage.
  val noDelegationFromRevoked =
    (last.kind == "delegate" and last.decision.allow) implies chainOf(leases, last.parent).forall(k => not(revoked.contains(k)))

  val safety = all {
    noEscalation, depthWellFormed, revocationClosed, noUseAfterRevoke,
    noUseAfterExpiry, perLeaseUseBound, authorityTransitive, noDelegationFromRevoked,
  }

  // ---------------------------------------------------------------- shared budgets (v2.7; were findings P1-P3)
  def subtreeUses(h: int): int = descendantsOf(leases, h).union(Set(h)).fold(0, (acc, k) => acc + uses.get(k))

  /// P1 A whole subtree stays within its root's max_uses.
  val subtreeUseBudget = leases.keys().forall(h => leases.get(h).parent != NONE or subtreeUses(h) <= leases.get(h).max_uses)

  /// P2 No use under an exhausted ancestor.
  val noUseUnderExhaustedAncestor = lastAllowedUse implies ancestorsOf(leases, last.slot).forall(k => uses.get(k) < leases.get(k).max_uses)

  /// P3 No delegation from an exhausted parent.
  val noDelegationFromExhausted =
    (last.kind == "delegate" and last.decision.allow) implies uses.get(last.parent) < leases.get(last.parent).max_uses

  // ---------------------------------------------------------------- witnesses (must be REACHABLE)
  // Each is the negation of a state we want the simulator to reach; a run must report a
  // violation, otherwise the invariants above may hold only because nothing happens.
  val witnessNoGrandchildUse = not(lastAllowedUse and leases.get(last.slot).depth == 2)
  val witnessNoCascade = not(last.kind == "revoke" and revoked.size() >= 3)
  val witnessNoExpiryDeny = not(last.kind == "use" and last.decision.reason == "lease_expired")
  val witnessNoEscalationDeny = not(last.kind == "delegate" and last.decision.reason == "lease_action_escalation")
  val witnessNoBudgetDeny = not(last.kind == "delegate" and last.decision.reason == "lease_budget_exceeded")
  /// A root whose budget is fully spent across its subtree (the bound is tight, not vacuous).
  val witnessNoFullBudget = not(leases.keys().exists(h => leases.get(h).parent == NONE and descendantsOf(leases, h).size() >= 2 and subtreeUses(h) == leases.get(h).max_uses))

  // ---------------------------------------------------------------- scenario tests (quint test)
  pure val L0: Lease = { actions: Set("read", "write"), resources: Set("a", "b"), expires_at: 5, max_uses: 3, depth: 0, parent: NONE }
  pure val L1: Lease = { actions: Set("read"), resources: Set("a"), expires_at: 4, max_uses: 2, depth: 1, parent: 0 }
  pure val L2: Lease = { actions: Set("read"), resources: Set("a"), expires_at: 3, max_uses: 1, depth: 2, parent: 1 }

  // Mirrors identity-leases.test.ts: issue, delegate twice, depth cap, then cascade.
  run cascadeTest =
    init
      .then(admit(0, L0, NONE)).expect(leases.keys() == Set(0))
      .then(admit(1, L1, 0)).expect(leases.keys() == Set(0, 1))
      .then(admit(2, L2, 1)).expect(leases.keys() == Set(0, 1, 2))
      .then(admit(3, { ...L2, depth: 3, parent: 2 }, 2)).expect(last.decision.reason == "lease_depth_exceeded")
      .then(admit(3, { ...L1, actions: Set("read", "delete") }, 0)).expect(last.decision.reason == "lease_action_escalation")
      .then(revokeAt(0)).expect(revoked == Set(0, 1, 2))
      .then(useAs(1, "read", "a")).expect(last.decision.reason == "lease_revoked")
      .then(admit(3, { ...L2, depth: 2, parent: 1 }, 1)).expect(last.decision.reason == "lease_revoked")

  // P1 by hand: two children cannot together reserve more than the root has.
  run sharedBudgetTest = {
    pure val R: Lease = { actions: Set("read"), resources: Set("a"), expires_at: 6, max_uses: 3, depth: 0, parent: NONE }
    pure val C2: Lease = { ...R, max_uses: 2, depth: 1, parent: 0 }
    pure val C1: Lease = { ...R, max_uses: 1, depth: 1, parent: 0 }
    init
      .then(admit(0, R, NONE)).then(admit(1, C2, 0)).expect(last.decision.allow and reservedOf(leases, 0) == 2)
      .then(admit(2, C2, 0)).expect(last.decision.reason == "lease_budget_exceeded")
      .then(admit(2, C1, 0)).expect(last.decision.allow and reservedOf(leases, 0) == 3)
      // The root has reserved everything: it cannot use or delegate any more.
      .then(useAs(0, "read", "a")).expect(last.decision.reason == "lease_exhausted")
      .then(2.reps(_ => useAs(1, "read", "a"))).expect(last.decision.allow)
      .then(useAs(1, "read", "a")).expect(last.decision.reason == "lease_exhausted")
      .then(useAs(2, "read", "a")).expect(last.decision.allow)
      .expect(subtreeUses(0) == 3 and subtreeUseBudget and safety)
  }
}
