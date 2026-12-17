# SPDX-License-Identifier: Apache-2.0
package airlock.identity_test

import rego.v1

import data.airlock.identity

d(i) := r if {
	r := identity.decision with input as i
}

h := "a3f1c2d4e5b6a7980a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef"

good_proof := {
	"method": "document_verified", "ial": "IAL2", "aal": "AAL2",
	"subject_hash": h, "verified_attributes_digest": h, "expires_at": 2000,
	"key_binding": {"prf": true, "credential_id": "cred-1", "user_verified": true},
}

base := {"data_classes": ["PHI"], "identity_proof": good_proof, "counter_signature_credential_id": "cred-1", "now": 1000}

code(i) := d(i).reason_code

test_not_required_for_unmarked if code({"data_classes": ["PUBLIC"]}) == "idp_not_required"

test_not_required_allows if d({"data_classes": []}).allow == true

test_missing_classes_fail_closed if code({"identity_proof": null}) == "idp_missing"

test_wrong_type_classes_fail_closed if code({"data_classes": "PHI"}) == "idp_missing"

test_every_sensitive_class_needs_proof if {
	every c in ["IP", "FINANCIAL", "PHI", "CUI", "ITAR"] {
		code({"data_classes": [c]}) == "idp_missing"
	}
}

test_proof_wrong_type if code(object.union(base, {"identity_proof": "yes"})) == "idp_missing"

test_session_social_email_rejected if {
	every m in ["session", "social", "email", null, 7] {
		code(object.union(base, {"identity_proof": object.union(good_proof, {"method": m})})) == "idp_login_method_rejected"
	}
}

test_ial1_rejected if code(object.union(base, {"identity_proof": object.union(good_proof, {"ial": "IAL1"})})) == "idp_ial_insufficient"

test_ial_wrong_type if code(object.union(base, {"identity_proof": object.union(good_proof, {"ial": 2})})) == "idp_ial_insufficient"

test_aal1_rejected if code(object.union(base, {"identity_proof": object.union(good_proof, {"aal": "AAL1"})})) == "idp_aal_insufficient"

test_ial3_aal3_accepted if d(object.union(base, {"identity_proof": object.union(good_proof, {"ial": "IAL3", "aal": "AAL3"})})).allow == true

test_subject_hash_required if code(object.union(base, {"identity_proof": object.union(good_proof, {"subject_hash": "jdoe@example"})})) == "idp_subject_unbound"

test_attributes_digest_required if code(object.union(base, {"identity_proof": object.union(good_proof, {"verified_attributes_digest": null})})) == "idp_attributes_unbound"

test_expired if code(object.union(base, {"now": 2000})) == "idp_expired"

test_no_now_fails_closed if code(object.remove(base, ["now"])) == "idp_expired"

test_expiry_wrong_type if code(object.union(base, {"identity_proof": object.union(good_proof, {"expires_at": "2030"})})) == "idp_expired"

test_no_prf if code(object.union(base, {"identity_proof": object.union(good_proof, {"key_binding": {"prf": false, "credential_id": "cred-1", "user_verified": true}})})) == "idp_no_hardware_prf"

# object.union merges deeply, so build these inputs without the base proof.
test_no_binding if code(object.union(object.remove(base, ["identity_proof"]), {"identity_proof": object.remove(good_proof, ["key_binding"])})) == "idp_no_hardware_prf"

test_binding_wrong_type if code(object.union(object.remove(base, ["identity_proof"]), {"identity_proof": object.union(object.remove(good_proof, ["key_binding"]), {"key_binding": "hw"})})) == "idp_no_hardware_prf"

test_credential_wrong_type if code(object.union(base, {"identity_proof": object.union(good_proof, {"key_binding": {"prf": true, "credential_id": 5, "user_verified": true}})})) == "idp_no_hardware_prf"

test_credential_empty if code(object.union(base, {"identity_proof": object.union(good_proof, {"key_binding": {"prf": true, "credential_id": "", "user_verified": true}})})) == "idp_no_hardware_prf"

test_uv_required if code(object.union(base, {"identity_proof": object.union(good_proof, {"key_binding": {"prf": true, "credential_id": "cred-1", "user_verified": "true"}})})) == "idp_user_not_verified"

test_counter_signature_key_must_match if code(object.union(base, {"counter_signature_credential_id": "cred-2"})) == "idp_key_mismatch"

test_counter_signature_missing if code(object.remove(base, ["counter_signature_credential_id"])) == "idp_key_mismatch"

test_verified if {
	r := d(base)
	r.allow == true
	r.status == "ALLOW"
	r.reason_code == "idp_verified"
}

test_denied_is_challenge if d(object.union(base, {"identity_proof": null})).status == "CHALLENGE_REQUIRED"
