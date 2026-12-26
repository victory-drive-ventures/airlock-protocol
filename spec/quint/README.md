# Quint models

Hand-written [Quint](https://quint-lang.org) models of the protocol's decision logic. `npm run test:quint`
(part of `npm run verify`) runs `scripts/quint-check.mjs`, which reads `checks.json`:

- `quint test` runs each spec's scenario tests.
- `quint run` simulates random executions (10,000 samples, 25 steps, seed 1) and checks every listed
  invariant against what it expects:
  - **hold**: no violation may be found.
  - **violate**: a violation must be found. This is either a *witness*, which shows the model actually
    reaches an interesting state (otherwise passing invariants prove nothing), or a recorded *finding*
    about the current design.

Simulation samples executions; it is not exhaustive. Exhaustive bounded checking (`quint verify`,
Apalache) needs Java 21 or later and is not part of the gate yet.

## `capability_leases.qnt` (WIRE-v2 §12.2-12.3)

Mirrors `policies/primitives/capability_leases.rego` clause for clause (same order, same reason
codes), and `CapabilityLeaseManager` in `src/wire/leases.ts` for issue, delegate, use and revoke.
`reserved` is derived from the stored children, as `CapabilityLeaseManager` keeps it. Bounded to 2
actions, 2 resources, 5 leases, depth 2, time 0-6, at most 3 uses per lease.

| Invariant | Meaning | Expected |
|---|---|---|
| `noEscalation` | a stored child never widens its parent (actions, resources, expiry, max uses) | hold |
| `depthWellFormed` | roots at depth 0, children one level down, none past the maximum depth | hold |
| `revocationClosed` | revoking a lease revokes every descendant | hold |
| `noUseAfterRevoke` | no use is allowed under a revoked lease or ancestor | hold |
| `noUseAfterExpiry` | no use is allowed at or after the expiry of the lease or any ancestor | hold |
| `perLeaseUseBound` | a lease's own uses plus its children's reservations never exceed its `max_uses` | hold |
| `authorityTransitive` | every ancestor grants what a lease was allowed to do | hold |
| `noDelegationFromRevoked` | nothing is delegated from a revoked lineage | hold |
| `subtreeUseBudget` | a whole subtree stays within its root's `max_uses` | hold (P1, since v2.7) |
| `noUseUnderExhaustedAncestor` | no use under an exhausted ancestor | hold (P2, since v2.7) |
| `noDelegationFromExhausted` | no delegation from an exhausted parent | hold (P3, since v2.7) |
| `witness*` | depth-2 use, 3-lease cascade, expiry, escalation and budget denials, and a subtree that spends exactly its root's budget are reachable | violate |

**P1-P3: shared budgets (WIRE v2.7, §12.3).** The first run of this model showed that in v2.6 each lease
counted only its own uses. Delegation consumed nothing, so a holder could delegate any number of children
and a root's `max_uses` capped nothing. v2.7 reserves a child's `max_uses` from its parent at delegation
and counts reservations toward exhaustion. Removing either half makes `subtreeUseBudget` fail again.
`sharedBudgetTest` walks the bound by hand.

## Not modelled

| Left out | Why |
|---|---|
| Canonical hashing | A slot stands for a lease hash. The manager treats an identical lease as the same lease (same counters; re-admission reserves nothing more) |
| Malformed input | Covered by the Rego suite at 100% coverage and by the fuzzer in `identity-leases.test.ts` |
| Signatures | Out of scope for these decisions |
| A clock that goes backwards | `nowSec` is injectable; the model's clock only moves forward |
| Concurrency | The manager is single-threaded and in memory |

A model checks the model, not the code. The link to the code is the clause-for-clause mirror above.
A trace-replay test against `CapabilityLeaseManager` and the compiled Wasm would make that link
mechanical, and is the next step.
