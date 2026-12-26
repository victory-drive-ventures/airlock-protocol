# SPDX-License-Identifier: Apache-2.0
package airlock.leases_test

import rego.v1

import data.airlock.leases

d(i) := r if {
	r := leases.decision with input as i
}

code(i) := d(i).reason_code

root := {"actions": ["read", "write"], "resources": ["repo:a", "repo:b"], "expires_at": 5000, "max_uses": 10, "uses": 0, "reserved": 0, "delegation_depth": 0, "parent_lease_hash": null}

child := {"actions": ["read"], "resources": ["repo:a"], "expires_at": 4000, "max_uses": 5, "uses": 0, "reserved": 0, "delegation_depth": 1, "parent_lease_hash": "ph"}

req := {"action": "read", "resource": "repo:a"}

on_root := {"lease": root, "admission": false, "now": 1000, "max_depth": 2, "revoked_chain": false, "request": req}

on_child := {"lease": child, "parent": root, "parent_hash": "ph", "admission": false, "now": 1000, "max_depth": 2, "revoked_chain": false, "request": req}

with_child(patch) := object.union(on_child, {"lease": object.union(child, patch)})

test_root_ok if {
	r := leases.decision with input as on_root
	r.allow == true
	r.reason_code == "lease_ok"
}

test_child_ok if code(on_child) == "lease_ok"

test_no_lease if code({"now": 1}) == "lease_malformed"

test_lease_wrong_type if code(object.union(on_root, {"lease": "x"})) == "lease_malformed"

test_wildcard_refused if code(object.union(on_root, {"lease": object.union(root, {"resources": ["repo:*"]})})) == "lease_malformed"

test_empty_actions if code(object.union(on_root, {"lease": object.union(root, {"actions": []})})) == "lease_malformed"

test_string_expiry if code(object.union(on_root, {"lease": object.union(root, {"expires_at": "9999"})})) == "lease_malformed"

test_zero_max_uses if code(object.union(on_root, {"lease": object.union(root, {"max_uses": 0})})) == "lease_malformed"

test_negative_uses if code(object.union(on_root, {"lease": object.union(root, {"uses": -5})})) == "lease_malformed"

test_negative_depth if code(object.union(on_root, {"lease": object.union(root, {"delegation_depth": -1})})) == "lease_malformed"

test_no_now if code(object.remove(on_root, ["now"])) == "lease_malformed"

test_revocation_flag_missing_fails_closed if code(object.remove(on_root, ["revoked_chain"])) == "lease_revoked"

test_revoked_cascade if code(object.union(on_child, {"revoked_chain": true})) == "lease_revoked"

test_parent_missing if code(object.remove(on_child, ["parent"])) == "lease_parent_missing"

test_parent_hash_mismatch if code(object.union(on_child, {"parent_hash": "other"})) == "lease_parent_missing"

test_depth_over_max if code(object.union(with_child({}), {"max_depth": 0})) == "lease_depth_exceeded"

test_depth_skip if code(with_child({"delegation_depth": 2})) == "lease_depth_exceeded"

test_root_with_depth if code(object.union(on_root, {"lease": object.union(root, {"delegation_depth": 1})})) == "lease_root_has_depth"

test_action_escalation if code(with_child({"actions": ["read", "delete"]})) == "lease_action_escalation"

test_resource_escalation if code(with_child({"resources": ["repo:c"]})) == "lease_resource_escalation"

test_expiry_escalation if code(with_child({"expires_at": 6000})) == "lease_expiry_escalation"

test_uses_escalation if code(with_child({"max_uses": 11})) == "lease_uses_escalation"

test_expired if code(object.union(on_root, {"now": 5000})) == "lease_expired"

test_parent_expired_child_dead if code(object.union(on_child, {"parent": object.union(root, {"expires_at": 4000}), "now": 4000})) == "lease_expired"

test_exhausted if code(object.union(on_root, {"lease": object.union(root, {"uses": 10})})) == "lease_exhausted"

test_action_not_granted if code(object.union(on_child, {"request": {"action": "write", "resource": "repo:a"}})) == "lease_action_not_granted"

test_resource_not_granted if code(object.union(on_child, {"request": {"action": "read", "resource": "repo:b"}})) == "lease_resource_not_granted"

test_request_missing if code(object.remove(on_root, ["request"])) == "lease_action_not_granted"

test_max_depth_missing_allows_roots_only if {
	code(object.remove(on_root, ["max_depth"])) == "lease_ok"
	code(object.remove(on_child, ["max_depth"])) == "lease_depth_exceeded"
}

test_max_depth_wrong_type if code(object.union(on_child, {"max_depth": "9"})) == "lease_depth_exceeded"

test_request_null if code(object.union(on_root, {"request": null})) == "lease_action_not_granted"

test_request_wrong_type if code(object.union(on_root, {"request": "read repo:a"})) == "lease_action_not_granted"

# ---------------------------------------------------------------- shared budgets (v2.7)

admit_child := object.union(on_child, {"admission": true})

test_admission_flag_required if {
	code(object.remove(on_root, ["admission"])) == "lease_malformed"
	code(object.union(on_root, {"admission": "yes"})) == "lease_malformed"
}

test_reserved_required if {
	# object.union merges deeply: replace the whole object by removing it first.
	code(object.union(object.remove(on_root, ["lease"]), {"lease": object.remove(root, ["reserved"])})) == "lease_malformed"
	code(object.union(on_root, {"lease": object.union(root, {"reserved": -1})})) == "lease_malformed"
	code(object.union(on_root, {"lease": object.union(root, {"reserved": "0"})})) == "lease_malformed"
	code(object.union(object.remove(on_child, ["parent"]), {"parent": object.remove(root, ["reserved"])})) == "lease_parent_missing"
}

test_child_fits_parent_budget if code(admit_child) == "lease_ok"

test_child_exactly_fills_budget if {
	code(object.union(admit_child, {"parent": object.union(root, {"uses": 3, "reserved": 2})})) == "lease_ok"
}

test_child_over_remaining_budget if {
	code(object.union(admit_child, {"parent": object.union(root, {"uses": 3, "reserved": 3})})) == "lease_budget_exceeded"
	code(object.union(admit_child, {"parent": object.union(root, {"uses": 10})})) == "lease_budget_exceeded"
}

# At use time the parent's reservation already includes this child: no budget check.
test_budget_not_rechecked_on_use if {
	code(object.union(on_child, {"parent": object.union(root, {"uses": 5, "reserved": 5})})) == "lease_ok"
}

test_reservation_exhausts_the_parent if {
	code(object.union(on_root, {"lease": object.union(root, {"uses": 4, "reserved": 6})})) == "lease_exhausted"
	code(object.union(on_root, {"lease": object.union(root, {"uses": 3, "reserved": 6})})) == "lease_ok"
}

test_escalation_reported_before_budget if {
	code(object.union(object.union(admit_child, {"lease": object.union(child, {"max_uses": 11})}), {"parent": object.union(root, {"reserved": 10})})) == "lease_uses_escalation"
}
