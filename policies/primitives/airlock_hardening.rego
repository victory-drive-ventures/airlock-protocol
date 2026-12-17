# SPDX-License-Identifier: Apache-2.0
# AIRLOCK-WIRE-v2.1 hardening policies (Apache-2.0). Same package and
# Decision shape as airlock_primitives.rego; fail-closed object.get reads,
# ordered else-chains that end in a final branch.
#
#   data.airlock.primitives.step_up_decision     may this high-risk call run
#                                                 with the counter-signature
#                                                 it carries? (WIRE-v2.1 §7.1)
#   data.airlock.primitives.revocation_decision  is any id the Visa rests on
#                                                 revoked by a verified
#                                                 CRL-Lite list? (§7.2)
#
# The PEP verifies the WebAuthn assertion and the CRL-Lite signature
# (src/wire/hardening.ts over @airlock/tarmac) and hands in booleans only.
package airlock.primitives

import rego.v1

# ---------------------------------------------------------------- Step-up

su_flag(name) if object.get(input, ["step_up", name], false) == true

# Only an explicit `high_risk: false` waives step-up; absent or odd values count as high-risk.
su_high_risk if object.get(input, "high_risk", true) != false

step_up_decision := deny("step_up_action_missing", "No action named for this call.", "HIGH") if {
	not is_string(object.get(input, "action", null))
} else := allow("step_up_not_required", "Call is not high-risk.", "LOW") if {
	not su_high_risk
} else := result(false, "CHALLENGE_REQUIRED", "step_up_required", "High-risk call needs a passkey counter-signature (Airlock-Step-Up).", "HIGH") if {
	not su_flag("present")
} else := deny("step_up_invalid", "The counter-signature did not verify.", "HIGH") if {
	not su_flag("verified")
} else := deny("step_up_not_action_bound", "The counter-signature approves a different action.", "CRITICAL") if {
	not su_flag("action_bound")
} else := result(false, "CHALLENGE_REQUIRED", "step_up_user_not_verified", "Passkey proved presence only; user verification is required.", "HIGH") if {
	not su_flag("user_verified")
} else := allow("step_up_countersigned", "Passkey counter-signature bound to this call.", "MEDIUM")

# ---------------------------------------------------------------- CRL-Lite

crl_verified if object.get(input, ["crl", "verified"], false) == true

revoked_flag(name) if object.get(input, ["revoked", name], true) != false

revocation_decision := deny("crl_unverified", "No verified CRL-Lite list; revocation status unknown.", "HIGH") if {
	not crl_verified
} else := deny("visa_revoked", "The Visa's jti is on the revocation list.", "CRITICAL") if {
	revoked_flag("visa_jti")
} else := deny("issuer_revoked", "The Visa issuer key is on the revocation list.", "CRITICAL") if {
	revoked_flag("issuer_kid")
} else := deny("holder_revoked", "The DPoP holder key is on the revocation list.", "CRITICAL") if {
	revoked_flag("holder_jkt")
} else := allow("not_revoked", "No id the Visa rests on is revoked.", "LOW")
