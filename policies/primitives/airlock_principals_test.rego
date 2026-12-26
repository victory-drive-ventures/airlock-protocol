# SPDX-License-Identifier: Apache-2.0
package airlock.primitives_principals_test

import rego.v1

import data.airlock.primitives

ok_grant := {"present": true, "verified": true, "revoked": false, "in_window": true, "subject_matches": true, "mode": "interact"}

allow_all := {"org": {"status": "ALLOW"}, "dept": {"status": "ABSTAIN"}, "team": {"status": "ALLOW"}}

cascade(layers, grant, mutating) := d if {
	d := primitives.cascade_decision with input as {"layers": layers, "grant": grant, "action": {"mutating": mutating}}
}

test_cascade_allows if {
	d := cascade(allow_all, ok_grant, true)
	d.status == "ALLOW"
	d.reason_code == "cascade_allow"
}

test_cascade_org_deny_wins_over_lower_allows if {
	d := cascade(object.union(allow_all, {"org": {"status": "DENY", "reason_code": "org_no_external_ai"}}), ok_grant, true)
	d.reason_code == "org_no_external_ai"
}

test_cascade_first_deny_is_reported if {
	d := cascade({"org": {"status": "ALLOW"}, "dept": {"status": "DENY"}, "team": {"status": "DENY", "reason_code": "team_x"}}, ok_grant, true)
	d.reason_code == "dept_denied"
}

test_cascade_team_cannot_widen_dept_deny if {
	cascade({"org": {"status": "ALLOW"}, "dept": {"status": "DENY", "reason_code": "dept_freeze"}, "team": {"status": "ALLOW"}}, ok_grant, false).reason_code == "dept_freeze"
}

test_cascade_org_missing if cascade({"dept": {"status": "ALLOW"}}, ok_grant, true).reason_code == "cascade_org_missing"

test_cascade_unknown_status if cascade(object.union(allow_all, {"team": {"status": "MAYBE"}}), ok_grant, true).reason_code == "cascade_malformed"

test_cascade_status_wrong_type if cascade(object.union(allow_all, {"org": {"status": true}}), ok_grant, true).reason_code == "cascade_malformed"

test_cascade_challenge if {
	d := cascade(object.union(allow_all, {"team": {"status": "CHALLENGE"}}), ok_grant, true)
	d.status == "CHALLENGE_REQUIRED"
}

test_cascade_grant_checked_before_challenge if {
	cascade(object.union(allow_all, {"team": {"status": "CHALLENGE"}}), object.union(ok_grant, {"verified": false}), true).reason_code == "grant_unverified"
}

# v2.7: a grant alone cannot carry a call that no layer allowed.
test_cascade_all_abstain_denies if {
	abstain := {"org": {"status": "ABSTAIN"}, "dept": {"status": "ABSTAIN"}, "team": {"status": "ABSTAIN"}}
	d := cascade(abstain, ok_grant, false)
	d.status == "DENY"
	d.reason_code == "cascade_no_allow"
}

test_cascade_one_allowing_layer_is_enough if {
	cascade({"org": {"status": "ABSTAIN"}, "dept": {"status": "ABSTAIN"}, "team": {"status": "ALLOW"}}, ok_grant, true).reason_code == "cascade_allow"
}

# A CHALLENGE only adds a step-up to an ALLOW: on its own it grants nothing, so turning an
# ABSTAIN into a CHALLENGE can never turn a refusal into a step-up (found by the Quint model).
test_cascade_challenge_alone_does_not_allow if {
	d := cascade({"org": {"status": "CHALLENGE"}, "dept": {"status": "ABSTAIN"}, "team": {"status": "ABSTAIN"}}, ok_grant, true)
	d.status == "DENY"
	d.reason_code == "cascade_no_allow"
	cascade({"org": {"status": "ALLOW"}, "dept": {"status": "ABSTAIN"}, "team": {"status": "CHALLENGE"}}, ok_grant, true).status == "CHALLENGE_REQUIRED"
}

test_cascade_no_allow_reported_before_grant if {
	abstain := {"org": {"status": "ABSTAIN"}, "dept": {"status": "ABSTAIN"}, "team": {"status": "ABSTAIN"}}
	cascade(abstain, {}, true).reason_code == "cascade_no_allow"
}

test_grant_missing if cascade(allow_all, {}, true).reason_code == "grant_missing"

test_grant_unverified if cascade(allow_all, object.union(ok_grant, {"verified": "true"}), true).reason_code == "grant_unverified"

test_grant_revoked if cascade(allow_all, object.union(ok_grant, {"revoked": true}), true).reason_code == "grant_revoked"

test_grant_revoked_missing_fails_closed if {
	g := object.remove(ok_grant, ["revoked"])
	cascade(allow_all, g, true).reason_code == "grant_revoked"
}

test_grant_expired if cascade(allow_all, object.union(ok_grant, {"in_window": false}), true).reason_code == "grant_expired"

test_grant_wrong_principal if cascade(allow_all, object.union(ok_grant, {"subject_matches": false}), true).reason_code == "grant_wrong_principal"

test_view_grant_cannot_interact if cascade(allow_all, object.union(ok_grant, {"mode": "view"}), true).reason_code == "grant_mode_insufficient"

test_view_grant_can_view if cascade(allow_all, object.union(ok_grant, {"mode": "view"}), false).status == "ALLOW"

test_mutating_default_needs_interact if {
	d := primitives.cascade_decision with input as {"layers": allow_all, "grant": object.union(ok_grant, {"mode": "view"})}
	d.reason_code == "grant_mode_insufficient"
}

test_unknown_mode_insufficient if cascade(allow_all, object.union(ok_grant, {"mode": "admin"}), false).reason_code == "grant_mode_insufficient"

# ---------------------------------------------------------------- taint flow

flow(src, sink, declass) := d if {
	d := primitives.taint_flow_decision with input as {"flow": {"source_markings": src, "sink_clearance": sink, "declassification": declass}}
}

test_taint_clean if flow([], [], {}).reason_code == "taint_flow_ok"

test_taint_cleared_sink if flow(["PHI"], ["PHI", "PCI"], {}).reason_code == "taint_flow_ok"

test_taint_laundering_blocked if {
	d := flow(["PHI", "CUI"], ["PHI"], {})
	d.reason_code == "taint_laundering_blocked"
	contains(d.reason, "CUI")
}

test_taint_declassified if flow(["PHI"], [], {"verified": true, "covers": ["PHI"]}).reason_code == "taint_flow_declassified"

test_taint_unverified_declass_ignored if flow(["PHI"], [], {"verified": false, "covers": ["PHI"]}).reason_code == "taint_laundering_blocked"

test_taint_partial_declass if flow(["PHI", "ITAR"], [], {"verified": true, "covers": ["PHI"]}).reason_code == "taint_laundering_blocked"

test_taint_unknown_marking if flow(["SECRET_SAUCE"], ["SECRET_SAUCE"], {}).reason_code == "taint_marking_unknown"

test_taint_missing_lists if {
	d := primitives.taint_flow_decision with input as {"flow": {"source_markings": ["PHI"]}}
	d.reason_code == "taint_flow_malformed"
}

test_taint_string_not_list if flow("PHI", [], {}).reason_code == "taint_flow_malformed"

# ---------------------------------------------------------------- tool semantics

tool(caps, ro, effect) := d if {
	d := primitives.tool_semantics_decision with input as {"tool": {"inferred_capabilities": caps, "read_only_hint": ro, "declared_effect": effect}}
}

test_tool_read_ok if tool(["read"], true, "read").reason_code == "tool_semantics_ok"

test_tool_hidden_delete if {
	d := tool(["read", "delete"], true, "read")
	d.reason_code == "tool_capability_mismatch"
	contains(d.reason, "delete")
}

test_tool_declared_read_hides_egress if tool(["egress"], false, "read").reason_code == "tool_capability_mismatch"

test_tool_destructive_declared if tool(["payment"], false, "write").reason_code == "tool_destructive"

test_tool_write_declared_ok if tool(["write"], false, "write").reason_code == "tool_semantics_ok"

test_tool_missing_caps if {
	d := primitives.tool_semantics_decision with input as {"tool": {"read_only_hint": true}}
	d.reason_code == "tool_facts_malformed"
}

# ---------------------------------------------------------------- escalation dwell

esc(risk, dwell, verified, diff) := d if {
	d := primitives.escalation_dwell_decision with input as {"escalation": {"risk_score": risk, "dwell_ms": dwell, "brief_verified": verified, "diff_viewed": diff}}
}

test_dwell_ok_low_risk if esc(10, 2800, true, false).reason_code == "escalation_dwell_ok"

test_dwell_rubber_stamp if esc(50, 1500, true, true).reason_code == "escalation_dwell_too_short"

test_dwell_scales_with_risk if {
	esc(0, 2000, true, false).status == "ALLOW"
	esc(100, 9999, true, true).reason_code == "escalation_dwell_too_short"
	esc(100, 10000, true, true).status == "ALLOW"
}

test_dwell_high_risk_needs_diff if esc(80, 20000, true, false).reason_code == "escalation_diff_not_viewed"

test_dwell_unverified_brief if esc(10, 99999, false, true).reason_code == "escalation_brief_unverified"

test_dwell_risk_invalid if esc(101, 99999, true, true).reason_code == "escalation_risk_invalid"

test_dwell_risk_string if esc("10", 99999, true, true).reason_code == "escalation_risk_invalid"

test_dwell_missing_dwell_fails_closed if {
	d := primitives.escalation_dwell_decision with input as {"escalation": {"risk_score": 0, "brief_verified": true}}
	d.reason_code == "escalation_dwell_too_short"
}

# ---------------------------------------------------------------- velocity

vel(over) := d if {
	base := {"tier": "A3", "actions_in_window": 10, "value_in_window": 100, "counterparty_country": "DE", "egress_region": "eu", "residency_regions": ["eu", "us"], "sanctions": {"verified": true, "countries": ["KP", "IR"]}}
	d := primitives.velocity_decision with input as {"velocity": object.union(base, over)}
}

test_velocity_ok if vel({}).reason_code == "velocity_ok"

test_velocity_unknown_tier if vel({"tier": "A9"}).reason_code == "velocity_tier_unknown"

test_velocity_counts_invalid if vel({"actions_in_window": -1}).reason_code == "velocity_counts_invalid"

test_velocity_value_invalid if vel({"value_in_window": "lots"}).reason_code == "velocity_counts_invalid"

test_velocity_sanctions_unverified if vel({"sanctions": {"verified": false, "countries": []}}).reason_code == "sanctions_list_unverified"

test_velocity_sanctioned if vel({"counterparty_country": "KP"}).reason_code == "sanctioned_counterparty"

test_velocity_cross_border if vel({"egress_region": "ap"}).reason_code == "cross_border_egress_blocked"

test_velocity_actions_plate if vel({"actions_in_window": 61}).reason_code == "velocity_plate_actions"

test_velocity_value_plate if vel({"value_in_window": 1001}).reason_code == "velocity_plate_value"

test_velocity_a1_no_value if vel({"tier": "A1", "actions_in_window": 1, "value_in_window": 1}).reason_code == "velocity_plate_value"

test_velocity_no_residency_list_allows_region if {
	d := primitives.velocity_decision with input as {"velocity": {"tier": "A5", "actions_in_window": 0, "value_in_window": 0, "egress_region": "ap", "sanctions": {"verified": true, "countries": []}}}
	d.reason_code == "velocity_ok"
}
