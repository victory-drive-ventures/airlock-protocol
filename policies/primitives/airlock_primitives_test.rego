# SPDX-License-Identifier: Apache-2.0
package airlock.primitives_test

import rego.v1

import data.airlock.primitives

jkt := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde"

# ---------------------------------------------------------------- Reef

test_reef_trusted_sink_allowed if {
	d := primitives.reef_decision with input as {"action": "mcp.network.post_webhook", "reef": {"origin": "trusted/internal", "verified": true}}
	d.status == "ALLOW"
}

test_reef_untrusted_sink_denied_critical if {
	d := primitives.reef_decision with input as {"action": "mcp.payments.transfer_funds", "reef": {"origin": "untrusted/external", "verified": true}}
	d.reason_code == "reef_untrusted_blocks_sink"
	d.blast_radius == "CRITICAL"
}

test_reef_untrusted_read_allowed if {
	d := primitives.reef_decision with input as {"action": "mcp.storage.local_wasm_query", "reef": {"origin": "untrusted/external", "verified": true}}
	d.status == "ALLOW"
}

test_reef_unverified_sink_denied if {
	d := primitives.reef_decision with input as {"action": "mcp.storage.write", "reef": {"origin": "trusted/internal", "verified": false}}
	d.reason_code == "reef_unverified_blocks_sink"
}

test_reef_missing_stamp_denied if {
	d := primitives.reef_decision with input as {"action": "mcp.storage.local_wasm_query"}
	d.reason_code == "reef_unstamped"
}

test_reef_bad_origin_denied if {
	d := primitives.reef_decision with input as {"action": "x", "reef": {"origin": "TRUSTED"}}
	d.reason_code == "reef_unstamped"
}

test_reef_action_wrong_type_denied if {
	d := primitives.reef_decision with input as {"action": 3, "reef": {"origin": "trusted/internal", "verified": true}}
	d.reason_code == "reef_action_missing"
}

test_reef_verified_truthy_string_not_trusted if {
	d := primitives.reef_decision with input as {"action": "mcp.code.execute", "reef": {"origin": "trusted/internal", "verified": "true"}}
	d.status == "DENY"
}

# ---------------------------------------------------------------- Visa

visa(scope, ttl) := {"scope": scope, "ttl_sec": ttl, "jkt": jkt}

test_visa_tool_scope_issuable if {
	d := primitives.visa_issue_decision with input as visa(["tool:fs.read"], 300)
	d.status == "ALLOW"
}

test_visa_privileged_short_ttl_issuable if {
	d := primitives.visa_issue_decision with input as visa(["action:mcp:privileged"], 120)
	d.status == "ALLOW"
}

test_visa_privileged_long_ttl_denied if {
	d := primitives.visa_issue_decision with input as visa(["tool:fs.read", "action:mcp:egress"], 121)
	d.reason_code == "visa_privileged_ttl_exceeded"
}

test_visa_over_ceiling_denied if {
	d := primitives.visa_issue_decision with input as visa(["tool:fs.read"], 901)
	d.reason_code == "visa_ttl_exceeded"
}

test_visa_wildcard_denied if {
	d := primitives.visa_issue_decision with input as visa(["*"], 60)
	d.reason_code == "visa_scope_invalid"
}

test_visa_empty_scope_denied if {
	d := primitives.visa_issue_decision with input as visa([], 60)
	d.reason_code == "visa_scope_invalid"
}

test_visa_scope_not_array_denied if {
	d := primitives.visa_issue_decision with input as visa("tool:fs.read", 60)
	d.reason_code == "visa_scope_invalid"
}

test_visa_mixed_types_in_scope_denied if {
	d := primitives.visa_issue_decision with input as visa(["tool:fs.read", 7], 60)
	d.reason_code == "visa_scope_invalid"
}

test_visa_ttl_missing_denied if {
	d := primitives.visa_issue_decision with input as {"scope": ["tool:fs.read"], "jkt": jkt}
	d.reason_code == "visa_ttl_invalid"
}

test_visa_ttl_string_denied if {
	d := primitives.visa_issue_decision with input as visa(["tool:fs.read"], "60")
	d.reason_code == "visa_ttl_invalid"
}

test_visa_unbound_denied if {
	d := primitives.visa_issue_decision with input as {"scope": ["tool:fs.read"], "ttl_sec": 60}
	d.reason_code == "visa_not_sender_constrained"
}

test_visa_jkt_wrong_type_denied if {
	d := primitives.visa_issue_decision with input as {"scope": ["tool:fs.read"], "ttl_sec": 60, "jkt": 5}
	d.reason_code == "visa_not_sender_constrained"
}

# -------------------------------------------------- Selective disclosure

classes := {"decision": "decision", "policy_sha256": "metadata", "patient_mrn": "phi", "email": "pii", "deal_value": "mna"}

test_disclosure_non_sensitive_allowed if {
	d := primitives.disclosure_decision with input as {"audience": "auditor", "disclose": ["decision", "policy_sha256"], "classes": classes}
	d.status == "ALLOW"
}

test_disclosure_empty_set_allowed if {
	d := primitives.disclosure_decision with input as {"audience": "public", "disclose": [], "classes": classes}
	d.status == "ALLOW"
}

test_disclosure_phi_denied_even_for_regulator if {
	d := primitives.disclosure_decision with input as {"audience": "regulator", "disclose": ["decision", "patient_mrn"], "classes": classes}
	d.reason_code == "disclosure_sensitive_claim"
	d.blast_radius == "CRITICAL"
	contains(d.reason, "patient_mrn")
}

test_disclosure_every_sensitive_class_denied if {
	every name in ["patient_mrn", "email", "deal_value"] {
		d := primitives.disclosure_decision with input as {"audience": "auditor", "disclose": [name], "classes": classes}
		d.reason_code == "disclosure_sensitive_claim"
	}
}

test_disclosure_unclassified_denied if {
	d := primitives.disclosure_decision with input as {"audience": "auditor", "disclose": ["mystery"], "classes": classes}
	d.reason_code == "disclosure_unclassified_claim"
}

test_disclosure_class_wrong_type_is_unclassified if {
	d := primitives.disclosure_decision with input as {"audience": "auditor", "disclose": ["decision"], "classes": {"decision": 1}}
	d.reason_code == "disclosure_unclassified_claim"
}

test_disclosure_missing_classes_denied if {
	d := primitives.disclosure_decision with input as {"audience": "auditor", "disclose": ["decision"]}
	d.reason_code == "disclosure_unclassified_claim"
}

test_disclosure_bad_audience_denied if {
	d := primitives.disclosure_decision with input as {"audience": "everyone", "disclose": ["decision"], "classes": classes}
	d.reason_code == "disclosure_audience_invalid"
}

test_disclosure_disclose_not_array_denied if {
	d := primitives.disclosure_decision with input as {"audience": "auditor", "disclose": "decision", "classes": classes}
	d.reason_code == "disclosure_request_invalid"
}

test_disclosure_empty_input_denied if {
	d := primitives.disclosure_decision with input as {}
	d.status == "DENY"
}
