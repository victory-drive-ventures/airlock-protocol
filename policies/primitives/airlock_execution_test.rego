# SPDX-License-Identifier: Apache-2.0
package airlock.primitives_test

import rego.v1

import data.airlock.primitives

key := concat("", ["ab" | some _ in numbers.range(1, 32)])

# ---------------------------------------------------------------- §9.1 idempotency

idem(p) := d if {
	d := primitives.idempotency_decision with input as {"idempotency": object.union({"key": key, "recomputed_match": true, "seen": false, "mutating": true}, p)}
}

test_idem_first_execution if idem({}).reason_code == "idempotency_ok"

test_idem_missing_or_malformed_key if {
	every k in [null, "", "abc", upper(key), 42] {
		idem({"key": k}).reason_code == "idempotency_key_missing"
	}
}

test_idem_absent_key_field if {
	d := primitives.idempotency_decision with input as {"idempotency": {"recomputed_match": true}}
	d.reason_code == "idempotency_key_missing"
}

test_idem_mismatch if idem({"recomputed_match": false}).reason_code == "idempotency_key_mismatch"

test_idem_mismatch_when_flag_absent if {
	d := primitives.idempotency_decision with input as {"idempotency": {"key": key}}
	d.reason_code == "idempotency_key_mismatch"
}

test_idem_duplicate_mutation_denied if idem({"seen": true}).reason_code == "idempotency_duplicate_mutation"

test_idem_mutating_defaults_true if {
	d := primitives.idempotency_decision with input as {"idempotency": {"key": key, "recomputed_match": true, "seen": true}}
	d.reason_code == "idempotency_duplicate_mutation"
}

test_idem_read_replay_ok if idem({"seen": true, "mutating": false}).reason_code == "idempotency_replay_read"

test_idem_empty_input_denied if {
	d := primitives.idempotency_decision with input as {}
	d.allow == false
}

# ---------------------------------------------------------------- §9.2 iteration caps

loop(l, extra) := d if {
	d := primitives.iteration_decision with input as object.union({"loop": object.union({"iteration_count": 3, "checkpoint_epoch": 0}, l), "session": {"checkpoint_epoch": 0}}, extra)
}

test_iter_ok if loop({}, {}).reason_code == "iteration_ok"

test_iter_cap_default_25 if {
	loop({"iteration_count": 24}, {}).reason_code == "iteration_ok"
	loop({"iteration_count": 25}, {}).reason_code == "continue_as_new_required"
}

test_iter_cap_configured if loop({"iteration_count": 5}, {"limits": {"max_iterations": 5}}).reason_code == "continue_as_new_required"

test_iter_cap_invalid if {
	every c in [0, -1, 2.5, "10", 5000] {
		loop({}, {"limits": {"max_iterations": c}}).reason_code == "iteration_cap_invalid"
	}
}

test_iter_fields_invalid if {
	every l in [{"iteration_count": -1}, {"iteration_count": 1.5}, {"iteration_count": "3"}, {"checkpoint_epoch": null}] {
		loop(l, {}).reason_code == "iteration_fields_invalid"
	}
}

test_iter_missing_loop_denied if {
	d := primitives.iteration_decision with input as {}
	d.reason_code == "iteration_fields_invalid"
}

test_iter_epoch_regressed if loop({"checkpoint_epoch": 1}, {"session": {"checkpoint_epoch": 2}}).reason_code == "checkpoint_epoch_regressed"

test_iter_continue_as_new_needs_verified_checkpoint if loop({"checkpoint_epoch": 1, "iteration_count": 0}, {}).reason_code == "checkpoint_unverified"

test_iter_continue_as_new_resets_count if loop({"checkpoint_epoch": 1, "iteration_count": 4}, {"checkpoint": {"verified": true}}).reason_code == "checkpoint_carried_iterations"

test_iter_continue_as_new_ok if loop({"checkpoint_epoch": 1, "iteration_count": 0}, {"checkpoint": {"verified": true}}).reason_code == "iteration_ok"

# ---------------------------------------------------------------- §9.3 bounded retrieval

ret_ok := {
	"allowed_domains": ["nist.gov", "example.org"],
	"retrieval": {"domain": "csrc.nist.gov", "content_type": "text/plain", "markup_detected": false, "query_bound": true, "highlight_count": 3, "total_chars": 900},
}

ret(r, extra) := d if {
	d := primitives.retrieval_decision with input as object.union(object.union(ret_ok, {"retrieval": object.union(ret_ok.retrieval, r)}), extra)
}

test_ret_ok if ret({}, {}).reason_code == "retrieval_ok"

test_ret_exact_domain_ok if ret({"domain": "EXAMPLE.org"}, {}).reason_code == "retrieval_ok"

test_ret_domain_not_pinned if {
	every d in ["evil.com", "nist.gov.evil.com", "notnist.gov", "", null] {
		ret({"domain": d}, {}).reason_code == "retrieval_domain_not_pinned"
	}
}

test_ret_no_allowlist_denied if ret({}, {"allowed_domains": null}).reason_code == "retrieval_domain_not_pinned"

test_ret_markup_denied if {
	ret({"markup_detected": true}, {}).reason_code == "retrieval_raw_markup"
	r := primitives.retrieval_decision with input as {"allowed_domains": ret_ok.allowed_domains, "retrieval": object.remove(ret_ok.retrieval, ["markup_detected"])}
	r.reason_code == "retrieval_raw_markup"
}

test_ret_content_type if {
	every t in ["text/html", "application/javascript", null] {
		ret({"content_type": t}, {}).reason_code == "retrieval_content_type"
	}
}

test_ret_unbounded if ret({"query_bound": false}, {}).reason_code == "retrieval_unbounded"

test_ret_counts_invalid if {
	ret({"highlight_count": 0}, {}).reason_code == "retrieval_counts_invalid"
	ret({"total_chars": -5}, {}).reason_code == "retrieval_counts_invalid"
}

test_ret_over_budget if {
	ret({"highlight_count": 9}, {}).reason_code == "retrieval_over_budget"
	ret({"total_chars": 4001}, {}).reason_code == "retrieval_over_budget"
	ret({"total_chars": 4001}, {"limits": {"max_chars": 8000}}).reason_code == "retrieval_ok"
}

# ---------------------------------------------------------------- §9.4 citations

cit(c) := d if {
	d := primitives.citation_decision with input as {"citations": object.union({"field_count": 3, "uncited_fields": [], "unknown_sources": [], "quotes_verified": true}, c)}
}

test_cit_ok if cit({}).reason_code == "citation_ok"

test_cit_invalid_lists if {
	cit({"uncited_fields": null}).reason_code == "citation_fields_invalid"
	cit({"unknown_sources": "x"}).reason_code == "citation_fields_invalid"
}

test_cit_empty_output if cit({"field_count": 0}).reason_code == "citation_empty_output"

test_cit_missing if cit({"uncited_fields": ["/price"]}).reason_code == "citation_missing"

test_cit_unknown_source if cit({"unknown_sources": ["https://evil.com/x"]}).reason_code == "citation_unknown_source"

test_cit_quote_mismatch if cit({"quotes_verified": false}).reason_code == "citation_quote_mismatch"

test_cit_empty_input_denied if {
	d := primitives.citation_decision with input as {}
	d.allow == false
}

# ---------------------------------------------------------------- §9.5 transitive impact

yubikey := {"verified": true, "authenticator_attachment": "cross-platform", "user_verified": true}

imp(m, extra) := d if {
	d := primitives.transitive_impact_decision with input as object.union({"impact": {"impacted_markings": m, "graph_current": true}}, extra)
}

test_impact_none if imp([], {}).reason_code == "transitive_impact_none"

test_impact_none_marking if imp(["NONE"], {}).reason_code == "transitive_impact_none"

test_impact_missing_metadata if {
	d := primitives.transitive_impact_decision with input as {"impact": {"graph_current": true}}
	d.reason_code == "impact_metadata_missing"
	imp("PCI", {}).reason_code == "impact_metadata_missing"
	imp([1], {}).reason_code == "impact_metadata_missing"
}

test_impact_unknown_marking if imp(["SECRET"], {}).reason_code == "impact_marking_unknown"

test_impact_stale_graph if {
	d := primitives.transitive_impact_decision with input as {"impact": {"impacted_markings": []}}
	d.reason_code == "impact_graph_stale"
}

test_impact_restricted_needs_step_up if {
	every m in [["PCI"], ["HIPAA"], ["CUI"], ["PHI", "PCI"]] {
		d := imp(m, {})
		d.status == "CHALLENGE_REQUIRED"
		d.reason_code == "transitive_impact_step_up"
	}
}

test_impact_platform_passkey_not_enough if imp(["CUI"], {"step_up": object.union(yubikey, {"authenticator_attachment": "platform"})}).reason_code == "transitive_impact_step_up"

test_impact_unverified_user_not_enough if imp(["CUI"], {"step_up": object.union(yubikey, {"user_verified": false})}).reason_code == "transitive_impact_step_up"

test_impact_hardware_step_up_approves if imp(["PCI", "CUI"], {"step_up": yubikey}).reason_code == "transitive_impact_approved"

test_impact_itar_needs_us_person if {
	imp(["ITAR"], {"step_up": yubikey}).reason_code == "impact_export_controlled"
	imp(["USML", "PCI"], {}).reason_code == "impact_export_controlled"
}

test_impact_itar_us_person_still_needs_step_up if {
	imp(["ITAR"], {"actor": {"us_person_attested": true}}).reason_code == "transitive_impact_step_up"
	imp(["ITAR"], {"actor": {"us_person_attested": true}, "step_up": yubikey}).reason_code == "transitive_impact_approved"
}

test_ret_invalid_budget_falls_back_to_default if {
	ret({"total_chars": 4001}, {"limits": {"max_chars": "lots"}}).reason_code == "retrieval_over_budget"
	ret({"highlight_count": 9}, {"limits": {"max_highlights": 0}}).reason_code == "retrieval_over_budget"
}
