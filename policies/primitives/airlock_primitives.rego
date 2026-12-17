# SPDX-License-Identifier: Apache-2.0
# AIRLOCK-WIRE-v2 primitive policies (Apache-2.0).
#
# Three decisions, each fail-closed (object.get reads, default DENY), each
# returning the v1 Decision shape so the same PEP plumbing carries them:
#
#   data.airlock.primitives.reef_decision        ingress: may a Reef-stamped
#                                                 payload reach this action?
#   data.airlock.primitives.visa_issue_decision  may a Visa with this scope
#                                                 and lifetime be minted?
#   data.airlock.primitives.disclosure_decision  may these claims of a
#                                                 Selective-Disclosure receipt
#                                                 be revealed to this audience?
#
# Each decision is an ordered else-chain that ends in a final branch, so it is
# defined for every input; if evaluation ever errors the rule is undefined
# and the PEP fails closed (FAIL_CLOSED in src/wire/index.ts).
#
# Like airlock.rego, these policies verify no signature: the PEP checks the
# Reef stamps, the Visa + DPoP binding and the Merkle proofs (src/wire/
# primitives.ts) and hands the results in as booleans.
package airlock.primitives

import rego.v1

result(allow, status, code, reason, radius) := {
	"allow": allow,
	"status": status,
	"reason": reason,
	"reason_code": code,
	"blast_radius": radius,
	"output_taint_lineage": [],
}

deny(code, reason, radius) := result(false, "DENY", code, reason, radius)

allow(code, reason, radius) := result(true, "ALLOW", code, reason, radius)

# ---------------------------------------------------------------- Reef

# Sinks an untrusted/external lineage may never reach (v1 action names).
reef_sinks := {
	"mcp.network.post_webhook",
	"mcp.payments.transfer_funds",
	"mcp.auth.delegate_capability",
	"mcp.storage.write",
	"mcp.code.execute",
}

reef_origin := o if {
	o := object.get(input, ["reef", "origin"], null)
	o in {"trusted/internal", "untrusted/external"}
} else := "missing"

reef_verified if object.get(input, ["reef", "verified"], false) == true

reef_action := a if {
	a := object.get(input, "action", null)
	is_string(a)
} else := ""

reef_decision := deny("reef_unstamped", "Payload carries no Reef stamp; absence of taint is not trust.", "HIGH") if {
	reef_origin == "missing"
} else := deny("reef_action_missing", "No action named for this payload.", "HIGH") if {
	reef_action == ""
} else := deny("reef_untrusted_blocks_sink", "Untrusted/external lineage cannot reach this sink.", "CRITICAL") if {
	reef_origin != "trusted/internal"
	reef_action in reef_sinks
} else := deny("reef_unverified_blocks_sink", "Reef lineage did not fully verify; sinks need verified lineage.", "HIGH") if {
	not reef_verified
	reef_action in reef_sinks
} else := allow("reef_admitted", "Reef lineage permits this action.", "LOW")

# ---------------------------------------------------------------- Visa

# Lifetime ceilings, seconds. Privileged scopes get the shortest window.
visa_max_ttl := 900

visa_privileged_ttl := 120

privileged_scopes := {"action:mcp:privileged", "action:mcp:egress", "action:osquery:mutation"}

visa_scope := s if {
	s := object.get(input, "scope", null)
	is_array(s)
	count(s) > 0
	every x in s {
		is_string(x)
		regex.match(`^(tool:[A-Za-z0-9_.:/-]{1,128}|action:(mcp|osquery):[a-z_]{2,32})$`, x)
	}
} else := []

visa_ttl := t if {
	t := object.get(input, "ttl_sec", null)
	is_number(t)
	t > 0
} else := -1

visa_privileged if {
	some s in visa_scope
	s in privileged_scopes
}

visa_dpop_key if regex.match(`^[A-Za-z0-9_-]{43}$`, object.get(input, "jkt", ""))

visa_issue_decision := deny("visa_scope_invalid", "Scope must be a non-empty list of tool:<name> / action:<class> entries; no wildcards.", "HIGH") if {
	count(visa_scope) == 0
} else := deny("visa_ttl_invalid", "ttl_sec must be a positive number.", "HIGH") if {
	visa_ttl < 0
} else := deny("visa_not_sender_constrained", "A Visa must be bound to a DPoP key thumbprint (cnf.jkt).", "HIGH") if {
	not visa_dpop_key
} else := deny("visa_ttl_exceeded", "Visa lifetime exceeds the JIT ceiling.", "MEDIUM") if {
	visa_ttl > visa_max_ttl
} else := deny("visa_privileged_ttl_exceeded", "Privileged scopes get at most a 120 s Visa.", "MEDIUM") if {
	visa_privileged
	visa_ttl > visa_privileged_ttl
} else := allow("visa_issuable", "Scope, lifetime and DPoP binding are within policy.", "LOW")

# -------------------------------------------------- Selective disclosure

# Claim classes that are never revealed raw to anyone: they are proven by
# Merkle inclusion only (the verifier learns the claim exists, not its value).
sensitive_classes := {"pii", "phi", "mna"}

audiences := {"auditor", "regulator", "counterparty", "public"}

disclosure_audience := a if {
	a := object.get(input, "audience", null)
	a in audiences
} else := "invalid"

disclosed := d if {
	d := object.get(input, "disclose", null)
	is_array(d)
} else := ["__invalid__"]

claim_class(name) := c if {
	c := object.get(input, ["classes", name], null)
	is_string(c)
} else := "unclassified"

blocked_claims contains name if {
	some name in disclosed
	claim_class(name) in sensitive_classes
}

unclassified_claims contains name if {
	some name in disclosed
	claim_class(name) == "unclassified"
}

disclosure_decision := deny("disclosure_audience_invalid", "Unknown disclosure audience.", "HIGH") if {
	disclosure_audience == "invalid"
} else := deny("disclosure_request_invalid", "disclose must be a list of claim names.", "HIGH") if {
	"__invalid__" in disclosed
} else := deny("disclosure_sensitive_claim", sprintf("Sensitive claims are proven by inclusion only, never revealed: %v", [sort([n | some n in blocked_claims])]), "CRITICAL") if {
	count(blocked_claims) > 0
} else := deny("disclosure_unclassified_claim", "Every disclosed claim needs a class; unclassified claims are treated as sensitive.", "HIGH") if {
	count(unclassified_claims) > 0
} else := allow("disclosure_permitted", "Only non-sensitive claims are revealed.", "LOW")
