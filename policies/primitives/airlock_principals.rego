# SPDX-License-Identifier: Apache-2.0
# AIRLOCK-WIRE-v2.4 multi-principal policies (Apache-2.0). Same package and
# Decision shape as airlock_primitives.rego; fail-closed object.get reads and
# ordered else-chains that end in a final branch.
#
#   cascade_decision          org -> dept -> team -> principal grant. A lower
#                             layer can only tighten: the first DENY (org first)
#                             wins, any CHALLENGE challenges, ABSTAIN inherits,
#                             and the org layer must speak. At least one layer
#                             must ALLOW (v2.7): with none there is nothing to
#                             inherit, so it denies. A CHALLENGE only adds a step-up
#                             to an ALLOW; it never grants on its own, so turning an
#                             ABSTAIN into a CHALLENGE can never widen. The call then needs
#                             a verified, unexpired, unrevoked principal grant
#                             whose mode covers it (view < interact).   (§10.1)
#   taint_flow_decision       high-watermark taint: data carrying a marking may
#                             reach a sink only if the sink is cleared for it or
#                             a human-signed declassification receipt covers
#                             it; otherwise it is taint laundering.     (§10.2)
#   tool_semantics_decision   a tool whose inferred capabilities are destructive
#                             cannot present itself as read-only.       (§10.3)
#   escalation_dwell_decision a Signed Escalation Brief approval faster than its
#                             risk-scaled dwell time is a rubber stamp.  (§10.4)
#   velocity_decision         autonomy-tier restrictor plates (A1-A5), a verified
#                             sanctions list and data-residency egress.  (§10.5)
#
# Rego verifies no signature: the PEP (src/wire/principals.ts) verifies grants,
# receipts and lists, propagates taint, and hands in facts.
package airlock.primitives

import rego.v1

# ---------------------------------------------------------------- §10.1 cascade

cascade_layers := ["org", "dept", "team"]

layer_status(l) := s if {
	s := object.get(input, ["layers", l, "status"], "MISSING")
	s in {"ALLOW", "DENY", "CHALLENGE", "ABSTAIN"}
} else := "MALFORMED"

layer_code(l) := c if {
	c := object.get(input, ["layers", l, "reason_code"], "")
	is_string(c)
	c != ""
} else := sprintf("%s_denied", [l])

cascade_malformed contains l if {
	some l in cascade_layers
	layer_status(l) == "MALFORMED"
}

first_deny := l if {
	denies := [l | some l in cascade_layers; layer_status(l) == "DENY"]
	count(denies) > 0
	l := denies[0]
}

allowing_layer if {
	some l in cascade_layers
	layer_status(l) == "ALLOW"
}

any_challenge if {
	some l in cascade_layers
	layer_status(l) == "CHALLENGE"
}

grant_mode_rank := {"view": 1, "interact": 2}

grant_needed_rank := 2 if {
	object.get(input, ["action", "mutating"], true) != false
} else := 1

grant_rank := r if {
	r := grant_mode_rank[str(["grant", "mode"])]
} else := 0

cascade_decision := deny("cascade_org_missing", "The organization layer did not evaluate.", "HIGH") if {
	object.get(input, ["layers", "org"], null) == null
} else := deny("cascade_malformed", "A policy layer returned an unknown status.", "HIGH") if {
	count(cascade_malformed) > 0
} else := deny(layer_code(first_deny), sprintf("Denied by the %s layer; lower layers cannot widen it.", [first_deny]), "HIGH") if {
	first_deny
} else := deny("cascade_no_allow", "No policy layer allowed the call; every layer abstained.", "HIGH") if {
	not allowing_layer
} else := deny("grant_missing", "No principal grant for this call.", "HIGH") if {
	not flag(["grant", "present"])
} else := deny("grant_unverified", "Principal grant signature did not verify.", "HIGH") if {
	not flag(["grant", "verified"])
} else := deny("grant_revoked", "Grantor or grantee was offboarded or the grant was revoked.", "HIGH") if {
	object.get(input, ["grant", "revoked"], true) != false
} else := deny("grant_expired", "Principal grant is outside its validity window.", "MEDIUM") if {
	object.get(input, ["grant", "in_window"], false) != true
} else := deny("grant_wrong_principal", "Grant was issued to a different principal or resource.", "HIGH") if {
	not flag(["grant", "subject_matches"])
} else := deny("grant_mode_insufficient", "A view grant cannot authorize an interaction.", "MEDIUM") if {
	grant_rank < grant_needed_rank
} else := challenge("cascade_step_up", "A policy layer requires a hardware-key step-up.", "MEDIUM") if {
	any_challenge
} else := allow("cascade_allow", "Every layer allows and the principal grant covers the call.", "LOW")

# ---------------------------------------------------------------- §10.2 taint flow

known_markings := {"PHI", "PCI", "CUI", "ITAR", "USML", "EAR"}

arr_at(path) := v if {
	v := object.get(input, path, null)
	is_array(v)
} else := null

source_markings := {m | some m in arr_at(["flow", "source_markings"])}

sink_clearance := {m | some m in arr_at(["flow", "sink_clearance"])}

declassified := {m | flag(["flow", "declassification", "verified"]); some m in arr_at(["flow", "declassification", "covers"])}

laundered := (source_markings - sink_clearance) - declassified

taint_lists_malformed if arr_at(["flow", "source_markings"]) == null

taint_lists_malformed if arr_at(["flow", "sink_clearance"]) == null

taint_flow_decision := deny("taint_flow_malformed", "Source markings and sink clearance must be lists.", "HIGH") if {
	taint_lists_malformed
} else := deny("taint_marking_unknown", "Unknown data marking.", "HIGH") if {
	count(source_markings - known_markings) > 0
} else := deny("taint_laundering_blocked", sprintf("Data marked %v would reach a sink not cleared for it without a signed declassification receipt.", [sort(laundered)]), "HIGH") if {
	count(laundered) > 0
} else := allow("taint_flow_declassified", "A human-signed declassification receipt covers the downgrade.", "MEDIUM") if {
	count(source_markings - sink_clearance) > 0
} else := allow("taint_flow_ok", "The sink is cleared for every marking.", "LOW")

# ---------------------------------------------------------------- §10.3 tool semantics

destructive_caps := {"delete", "exec", "payment", "credential", "egress", "admin", "write"}

inferred_caps := {c | some c in arr_at(["tool", "inferred_capabilities"])}

claims_read_only if flag(["tool", "read_only_hint"])

claims_read_only if str(["tool", "declared_effect"]) == "read"

tool_semantics_decision := deny("tool_facts_malformed", "Inferred capabilities must be a list.", "HIGH") if {
	arr_at(["tool", "inferred_capabilities"]) == null
} else := deny("tool_capability_mismatch", sprintf("Tool claims read-only but its interface implies %v.", [sort(inferred_caps & destructive_caps)]), "HIGH") if {
	claims_read_only
	count(inferred_caps & destructive_caps) > 0
} else := challenge("tool_destructive", "Destructive tool capabilities need a step-up.", "MEDIUM") if {
	count(inferred_caps & {"delete", "exec", "payment", "credential", "admin"}) > 0
} else := allow("tool_semantics_ok", "Tool capabilities match its declared effect.", "LOW")

# ---------------------------------------------------------------- §10.4 escalation dwell

risk_score := r if {
	r := object.get(input, ["escalation", "risk_score"], null)
	is_number(r)
	r >= 0
	r <= 100
} else := -1

# 2 s floor plus 80 ms per risk point (10 s at risk 100).
required_dwell_ms := 2000 + (risk_score * 80)

escalation_dwell_decision := deny("escalation_risk_invalid", "Risk score must be 0-100.", "HIGH") if {
	risk_score < 0
} else := deny("escalation_brief_unverified", "The Signed Escalation Brief did not verify.", "HIGH") if {
	not flag(["escalation", "brief_verified"])
} else := challenge("escalation_dwell_too_short", sprintf("Approved after %v ms; risk %v needs at least %v ms on the brief.", [int_at(["escalation", "dwell_ms"]), risk_score, required_dwell_ms]), "MEDIUM") if {
	int_at(["escalation", "dwell_ms"]) < required_dwell_ms
} else := challenge("escalation_diff_not_viewed", "High-risk approvals need the side-by-side diff opened first.", "MEDIUM") if {
	risk_score >= 70
	not flag(["escalation", "diff_viewed"])
} else := allow("escalation_dwell_ok", "The approver spent the required time on the brief.", "LOW")

# ---------------------------------------------------------------- §10.5 velocity plates

velocity_plates := {
	"A1": {"max_actions": 5, "max_value": 0},
	"A2": {"max_actions": 20, "max_value": 100},
	"A3": {"max_actions": 60, "max_value": 1000},
	"A4": {"max_actions": 200, "max_value": 10000},
	"A5": {"max_actions": 1000, "max_value": 100000},
}

plate := velocity_plates[str(["velocity", "tier"])]

sanctioned := {c | some c in arr_at(["velocity", "sanctions", "countries"])}

residency := {r | some r in arr_at(["velocity", "residency_regions"])}

velocity_counts_invalid if int_at(["velocity", "actions_in_window"]) < 0

velocity_counts_invalid if int_at(["velocity", "value_in_window"]) < 0

velocity_decision := deny("velocity_tier_unknown", "Unknown autonomy tier.", "HIGH") if {
	not plate
} else := deny("velocity_counts_invalid", "Window counts must be non-negative integers.", "HIGH") if {
	velocity_counts_invalid
} else := deny("sanctions_list_unverified", "No verified sanctions list; cross-border actions are blocked.", "HIGH") if {
	not flag(["velocity", "sanctions", "verified"])
} else := deny("sanctioned_counterparty", "Counterparty jurisdiction is on the sanctions list.", "CRITICAL") if {
	str(["velocity", "counterparty_country"]) in sanctioned
} else := deny("cross_border_egress_blocked", "Egress region is outside the permitted data-residency regions.", "HIGH") if {
	arr_at(["velocity", "residency_regions"]) != null
	not str(["velocity", "egress_region"]) in residency
} else := deny("velocity_plate_actions", sprintf("Tier %v allows %v actions per window.", [str(["velocity", "tier"]), plate.max_actions]), "MEDIUM") if {
	int_at(["velocity", "actions_in_window"]) > plate.max_actions
} else := deny("velocity_plate_value", sprintf("Tier %v allows value %v per window.", [str(["velocity", "tier"]), plate.max_value]), "MEDIUM") if {
	int_at(["velocity", "value_in_window"]) > plate.max_value
} else := allow("velocity_ok", "Within the tier's restrictor plate.", "LOW")
