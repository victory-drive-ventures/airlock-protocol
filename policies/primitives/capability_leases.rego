# SPDX-License-Identifier: Apache-2.0
# Non-escalating capability leases. Entrypoint airlock/leases/decision.
# TS mirror: decideLease in src/wire/leases.ts (Wasm-pinned in src/wire/leases.test.ts).
#
# A lease grants actions on resources until expires_at, for at most max_uses uses.
# A child lease is delegated from a parent (parent_lease_hash) and may only narrow:
#   child.actions   subset of parent.actions
#   child.resources subset of parent.resources
#   child.expires_at <= parent.expires_at, child.max_uses <= parent.max_uses
#   child.delegation_depth == parent.delegation_depth + 1 <= max_depth
# Revocation cascades: the host passes `revoked_chain` true when the lease or any
# ancestor is revoked. Malformed input, a missing parent, or any escalation denies.
#
# Use budgets are shared down the tree (WIRE v2.7, reserve at delegation). Each lease carries
# host state `uses` and `reserved` (the sum of its children's max_uses). When a child is
# admitted (`admission: true`) it must fit in what its parent has left:
#   child.max_uses <= parent.max_uses - parent.uses - parent.reserved
# and a lease is exhausted once uses + reserved >= max_uses. So a whole subtree never uses
# more than its root's max_uses. Reservations are not refunded when a child is revoked.
package airlock.leases

import rego.v1

lease := l if {
	l := object.get(input, "lease", null)
	is_object(l)
} else := null

parent := p if {
	p := object.get(input, "parent", null)
	is_object(p)
} else := null

str_set(v) := s if {
	is_array(v)
	count(v) > 0
	every x in v {
		is_string(x)
		x != ""
		not contains(x, "*")
	}
	s := {x | some x in v}
}

well_formed(l) if {
	is_object(l)
	str_set(object.get(l, "actions", null))
	str_set(object.get(l, "resources", null))
	is_number(object.get(l, "expires_at", null))
	mu := object.get(l, "max_uses", null)
	is_number(mu)
	mu >= 1
	dd := object.get(l, "delegation_depth", null)
	is_number(dd)
	dd >= 0
	u := object.get(l, "uses", null)
	is_number(u)
	u >= 0
	rs := object.get(l, "reserved", null)
	is_number(rs)
	rs >= 0
}

max_depth := m if {
	m := object.get(input, "max_depth", null)
	is_number(m)
} else := 0

now := n if {
	n := object.get(input, "now", null)
	is_number(n)
} else := null

is_child if {
	ph := object.get(lease, "parent_lease_hash", null)
	ph != null
}

parent_hash_ok if {
	object.get(lease, "parent_lease_hash", null) == object.get(input, "parent_hash", "")
}

# A non-object request becomes {} so the grant checks below refuse rather than go undefined.
request := q if {
	q := object.get(input, "request", null)
	is_object(q)
} else := {}

request_action := object.get(request, "action", null)

request_resource := object.get(request, "resource", null)

admission := a if {
	a := object.get(input, "admission", null)
	is_boolean(a)
} else := null

decision := r("lease_malformed") if {
	not well_formed(lease)
} else := r("lease_malformed") if {
	now == null
} else := r("lease_malformed") if {
	admission == null
} else := r("lease_revoked") if {
	object.get(input, "revoked_chain", true) != false
} else := r("lease_parent_missing") if {
	is_child
	not well_formed(parent)
} else := r("lease_parent_missing") if {
	is_child
	not parent_hash_ok
} else := r("lease_depth_exceeded") if {
	lease.delegation_depth > max_depth
} else := r("lease_depth_exceeded") if {
	is_child
	lease.delegation_depth != parent.delegation_depth + 1
} else := r("lease_root_has_depth") if {
	not is_child
	lease.delegation_depth != 0
} else := r("lease_action_escalation") if {
	is_child
	count(str_set(lease.actions) - str_set(parent.actions)) > 0
} else := r("lease_resource_escalation") if {
	is_child
	count(str_set(lease.resources) - str_set(parent.resources)) > 0
} else := r("lease_expiry_escalation") if {
	is_child
	lease.expires_at > parent.expires_at
} else := r("lease_uses_escalation") if {
	is_child
	lease.max_uses > parent.max_uses
} else := r("lease_budget_exceeded") if {
	is_child
	admission == true
	lease.max_uses > (parent.max_uses - parent.uses) - parent.reserved
} else := r("lease_expired") if {
	now >= lease.expires_at
} else := r("lease_exhausted") if {
	lease.uses + lease.reserved >= lease.max_uses
} else := r("lease_action_not_granted") if {
	not request_action in str_set(lease.actions)
} else := r("lease_resource_not_granted") if {
	not request_resource in str_set(lease.resources)
} else := {"allow": true, "status": "ALLOW", "reason_code": "lease_ok"}

r(code) := {"allow": false, "status": "DENY", "reason_code": code}
