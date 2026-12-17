# SPDX-License-Identifier: Apache-2.0
package airlock.primitives_test

import rego.v1

import data.airlock.primitives

su_ok := {"present": true, "verified": true, "action_bound": true, "user_verified": true}

test_step_up_low_risk_allowed if {
	d := primitives.step_up_decision with input as {"action": "mcp:read", "high_risk": false}
	d.reason_code == "step_up_not_required"
}

test_step_up_missing_challenges if {
	d := primitives.step_up_decision with input as {"action": "mcp:egress", "high_risk": true}
	d.status == "CHALLENGE_REQUIRED"
}

test_step_up_countersigned_allowed if {
	d := primitives.step_up_decision with input as {"action": "mcp:egress", "high_risk": true, "step_up": su_ok}
	d.allow
}

test_step_up_wrong_action_critical if {
	d := primitives.step_up_decision with input as {"action": "mcp:egress", "high_risk": true, "step_up": object.union(su_ok, {"action_bound": false})}
	d.blast_radius == "CRITICAL"
}

test_step_up_absent_or_odd_high_risk_is_high_risk if {
	every inp in [{"action": "mcp:egress"}, {"action": "mcp:egress", "high_risk": "no"}, {"action": "mcp:egress", "high_risk": null}] {
		d := primitives.step_up_decision with input as inp
		not d.allow
	}
}

test_step_up_wrong_types_deny if {
	every inp in [{}, {"action": 3, "high_risk": false}, {"action": "mcp:egress", "high_risk": true, "step_up": {"present": "true", "verified": 1, "action_bound": true, "user_verified": true}}] {
		d := primitives.step_up_decision with input as inp
		not d.allow
	}
}

clean := {"crl": {"verified": true, "seq": 4}, "revoked": {"visa_jti": false, "issuer_kid": false, "holder_jkt": false}}

test_revocation_clean_allowed if {
	d := primitives.revocation_decision with input as clean
	d.allow
}

test_revocation_each_id_denies if {
	every k in ["visa_jti", "issuer_kid", "holder_jkt"] {
		d := primitives.revocation_decision with input as object.union(clean, {"revoked": object.union(clean.revoked, {k: true})})
		d.blast_radius == "CRITICAL"
	}
}

test_revocation_unverified_or_missing_denies if {
	every inp in [{}, {"crl": {"verified": "true"}}, {"crl": {"verified": true}}, {"crl": {"verified": true}, "revoked": {"visa_jti": null}}] {
		d := primitives.revocation_decision with input as inp
		not d.allow
	}
}
