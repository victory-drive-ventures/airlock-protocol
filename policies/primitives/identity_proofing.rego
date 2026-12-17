# SPDX-License-Identifier: Apache-2.0
# Identity proofing for high-consequence mutations. Entrypoint airlock/identity/decision.
# TS mirror: decideIdentityProof in src/wire/identity.ts (Wasm-pinned in src/wire/identity.test.ts).
#
# A mutation that touches IP, FINANCIAL, PHI, CUI or ITAR data needs dual attestation:
#   1. an IdentityProofClaim from a document-verified identity proofing provider at
#      NIST SP 800-63 IAL2 / AAL2 or higher (provider-neutral; the host verifies the
#      provider's signature and passes the outcome), and
#   2. a hardware key binding: a WebAuthn credential with the PRF extension and user
#      verification, the same credential that counter-signed the request.
# Session-only, social and email logins never satisfy it. Everything fails closed.
package airlock.identity

import rego.v1

sensitive_classes := {"IP", "FINANCIAL", "PHI", "CUI", "ITAR"}

accepted_methods := {"document_verified"}

ial_rank := {"IAL1": 1, "IAL2": 2, "IAL3": 3}

aal_rank := {"AAL1": 1, "AAL2": 2, "AAL3": 3}

classes := {c | some c in object.get(input, "data_classes", [])}

needs_proof if {
	not is_array(object.get(input, "data_classes", null))
}

needs_proof if {
	some c in classes
	c in sensitive_classes
}

# Absent or wrong-typed objects become {} (never null): object.get on a non-object is an
# error, which would leave a refusal clause undefined and let the chain fall through.
proof := p if {
	p := object.get(input, "identity_proof", null)
	is_object(p)
} else := {}

binding := b if {
	b := object.get(proof, "key_binding", null)
	is_object(b)
} else := {}

rank(table, v) := r if {
	is_string(v)
	r := object.get(table, v, 0)
} else := 0

now := n if {
	n := object.get(input, "now", null)
	is_number(n)
} else := null

expired if {
	exp := object.get(proof, "expires_at", null)
	not is_number(exp)
}

expired if {
	now == null
}

expired if {
	exp := object.get(proof, "expires_at", null)
	is_number(exp)
	is_number(now)
	now >= exp
}

digest_ok(v) if {
	is_string(v)
	regex.match(`^[0-9a-f]{64}$`, v)
}

decision := r("idp_not_required", true) if {
	not needs_proof
} else := r("idp_missing", false) if {
	proof == {}
} else := r("idp_login_method_rejected", false) if {
	not object.get(proof, "method", "") in accepted_methods
} else := r("idp_ial_insufficient", false) if {
	rank(ial_rank, object.get(proof, "ial", null)) < 2
} else := r("idp_aal_insufficient", false) if {
	rank(aal_rank, object.get(proof, "aal", null)) < 2
} else := r("idp_subject_unbound", false) if {
	not digest_ok(object.get(proof, "subject_hash", null))
} else := r("idp_attributes_unbound", false) if {
	not digest_ok(object.get(proof, "verified_attributes_digest", null))
} else := r("idp_expired", false) if {
	expired
} else := r("idp_no_hardware_prf", false) if {
	not object.get(binding, "prf", false) == true
} else := r("idp_no_hardware_prf", false) if {
	cid := object.get(binding, "credential_id", "")
	not is_string(cid)
} else := r("idp_no_hardware_prf", false) if {
	object.get(binding, "credential_id", "") == ""
} else := r("idp_user_not_verified", false) if {
	not object.get(binding, "user_verified", false) == true
} else := r("idp_key_mismatch", false) if {
	object.get(binding, "credential_id", "") != object.get(input, "counter_signature_credential_id", null)
} else := r("idp_verified", true)

r(code, ok) := {"allow": ok, "status": status(ok), "reason_code": code}

status(true) := "ALLOW"

status(false) := "CHALLENGE_REQUIRED"
