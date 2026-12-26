# SPDX-License-Identifier: Apache-2.0
package airlock.authz_test

import rego.v1
import data.airlock.authz.decision

test_default_deny_unknown_action if {
    d := decision with input as {"action": "nothing.recognized", "taint_lineage": []}
    d.status == "DENY"
    d.blast_radius == "HIGH"
    not d.allow
}

test_default_deny_missing_taint_key if {
    d := decision with input as {"action": "nothing.recognized"}
    d.status == "DENY"
    d.output_taint_lineage == []
}

test_exfil_blocked_when_tainted if {
    d := decision with input as {
        "action": "mcp.network.post_webhook",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
    }
    d.status == "DENY"
    d.blast_radius == "CRITICAL"
    not d.allow
}

test_exfil_falls_to_default_when_untainted if {
    # No rule allows webhook posts outright -- absent the taint-violation
    # match, this must fall through to the default deny, not be allowed.
    d := decision with input as {
        "action": "mcp.network.post_webhook",
        "taint_lineage": [],
    }
    d.status == "DENY"
    d.blast_radius == "HIGH"
}

test_local_read_allowed_with_internal_verified if {
    d := decision with input as {
        "action": "mcp.storage.local_wasm_query",
        "taint_lineage": ["INTERNAL_VERIFIED"],
    }
    d.allow
    d.blast_radius == "LOW"
}

test_local_read_allowed_with_principal_signed if {
    d := decision with input as {
        "action": "mcp.storage.local_wasm_query",
        "taint_lineage": ["PRINCIPAL_SIGNED"],
    }
    d.allow
}

test_local_read_denied_when_taint_unknown_regression if {
    # Regression test: an empty/absent taint claim must NOT be treated as
    # equivalent to a verified one. This was the bug: absence of
    # UNTRUSTED_EXTERNAL alone used to be enough to grant ALLOW.
    d := decision with input as {
        "action": "mcp.storage.local_wasm_query",
        "taint_lineage": [],
    }
    not d.allow
    d.status == "DENY"
}

test_local_read_denied_when_externally_tainted if {
    d := decision with input as {
        "action": "mcp.storage.local_wasm_query",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
    }
    not d.allow
}

test_dom_extract_allows_and_adds_taint if {
    d := decision with input as {
        "action": "mcp.browser.extract_dom",
        "taint_lineage": [],
    }
    d.allow
    d.output_taint_lineage == ["UNTRUSTED_EXTERNAL"]
}

test_dom_extract_preserves_existing_taint_without_duplicating if {
    d := decision with input as {
        "action": "mcp.browser.extract_dom",
        "taint_lineage": ["UNTRUSTED_EXTERNAL", "PRINCIPAL_SIGNED"],
    }
    d.allow
    d.output_taint_lineage == ["PRINCIPAL_SIGNED", "UNTRUSTED_EXTERNAL"]
}

test_challenge_required_for_401_handshake if {
    d := decision with input as {
        "action": "http.challenge.401_handshake",
        "taint_lineage": [],
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

test_delegate_allowed_with_sdjwt_dpop if {
    d := decision with input as {
        "action": "mcp.auth.delegate_capability",
        "taint_lineage": [],
        "attestation_scheme": "SD-JWT+DPoP",
    }
    d.allow
    d.blast_radius == "LOW"
}

test_delegate_allowed_with_noir_ultrahonk if {
    d := decision with input as {
        "action": "mcp.auth.delegate_capability",
        "taint_lineage": [],
        "attestation_scheme": "Noir/UltraHonk",
    }
    d.allow
}

test_delegate_denied_for_unrecognized_scheme if {
    d := decision with input as {
        "action": "mcp.auth.delegate_capability",
        "taint_lineage": [],
        "attestation_scheme": "self-asserted-trust-me",
    }
    not d.allow
    d.status == "DENY"
}

test_delegate_denied_when_scheme_absent if {
    d := decision with input as {"action": "mcp.auth.delegate_capability", "taint_lineage": []}
    not d.allow
}

# ---------------------------------------------------------------------------
# Consumer & SMB tier
# ---------------------------------------------------------------------------

test_messaging_bridge_denied_when_untrusted if {
    d := decision with input as {
        "action": "comms.messaging.bridge",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
    }
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_messaging_bridge_allowed_when_verified_thread if {
    d := decision with input as {"action": "comms.messaging.bridge", "taint_lineage": []}
    d.allow
}

test_insurance_interlock_allowed_with_sdjwt if {
    d := decision with input as {
        "action": "insurance.claims.policy_interlock",
        "taint_lineage": [],
        "attestation_scheme": "SD-JWT+DPoP",
    }
    d.allow
}

test_insurance_interlock_challenge_without_proof if {
    d := decision with input as {"action": "insurance.claims.policy_interlock", "taint_lineage": []}
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

test_insurance_interlock_challenge_when_scheme_absent_entirely if {
    # Regression guard: an absent attestation_scheme field must not be
    # treated as an undefined (silently default-denied) comparison.
    d := decision with input as {"action": "insurance.claims.policy_interlock"}
    d.status == "CHALLENGE_REQUIRED"
}

test_hipaa_interlock_blocks_phi_to_untrusted_sink if {
    d := decision with input as {
        "action": "healthcare.rx.hipaa_interlock",
        "taint_lineage": ["PHI", "UNTRUSTED_EXTERNAL"],
    }
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_hipaa_interlock_allows_internal_phi_read if {
    d := decision with input as {
        "action": "healthcare.rx.hipaa_interlock",
        "taint_lineage": ["PHI"],
    }
    d.allow
    d.output_taint_lineage == ["PHI"]
}

test_p2p_guard_denied_when_recipient_untrusted if {
    d := decision with input as {
        "action": "commerce.p2p.transfer_guard",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "amount": 10,
        "limit": 500,
    }
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_p2p_guard_challenge_above_threshold if {
    d := decision with input as {
        "action": "commerce.p2p.transfer_guard",
        "taint_lineage": [],
        "amount": 750,
        "limit": 500,
    }
    d.status == "CHALLENGE_REQUIRED"
}

test_p2p_guard_allowed_within_threshold if {
    d := decision with input as {
        "action": "commerce.p2p.transfer_guard",
        "taint_lineage": [],
        "amount": 200,
        "limit": 500,
    }
    d.allow
}

test_autopay_guard_blocks_spoofed_invoice if {
    d := decision with input as {
        "action": "bills.autopay.subscription_guard",
        "taint_lineage": [],
        "amount": 430,
        "limit": 120,
    }
    not d.allow
    d.status == "DENY"
}

test_autopay_guard_allows_normal_variance if {
    d := decision with input as {
        "action": "bills.autopay.subscription_guard",
        "taint_lineage": [],
        "amount": 118,
        "limit": 120,
    }
    d.allow
}

test_fashion_drop_challenge_above_ceiling if {
    d := decision with input as {
        "action": "commerce.merchant.fashion_drop",
        "taint_lineage": [],
        "amount": 450,
        "limit": 300,
    }
    d.status == "CHALLENGE_REQUIRED"
}

test_fashion_drop_allows_and_taints_session if {
    d := decision with input as {
        "action": "commerce.merchant.fashion_drop",
        "taint_lineage": [],
        "amount": 150,
        "limit": 300,
    }
    d.allow
    d.output_taint_lineage == ["UNTRUSTED_EXTERNAL"]
}

test_equities_interlock_denied_when_injected if {
    d := decision with input as {
        "action": "markets.equities.order_interlock",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "amount": 100,
        "limit": 10000,
    }
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_equities_interlock_challenge_above_band if {
    d := decision with input as {
        "action": "markets.equities.order_interlock",
        "taint_lineage": [],
        "amount": 50000,
        "limit": 10000,
    }
    d.status == "CHALLENGE_REQUIRED"
}

test_equities_interlock_allowed_within_band if {
    d := decision with input as {
        "action": "markets.equities.order_interlock",
        "taint_lineage": [],
        "amount": 500,
        "limit": 10000,
    }
    d.allow
}

test_gaming_wager_denied_when_bot_injected if {
    d := decision with input as {
        "action": "gaming.assets.trade_and_wager",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "amount": 50,
        "limit": 200,
    }
    not d.allow
}

test_gaming_wager_challenge_above_bankroll_cap if {
    d := decision with input as {
        "action": "gaming.assets.trade_and_wager",
        "taint_lineage": [],
        "amount": 500,
        "limit": 200,
    }
    d.status == "CHALLENGE_REQUIRED"
}

test_gaming_wager_allowed_within_cap if {
    d := decision with input as {
        "action": "gaming.assets.trade_and_wager",
        "taint_lineage": [],
        "amount": 50,
        "limit": 200,
    }
    d.allow
}

test_travel_kyc_challenge_without_proof if {
    d := decision with input as {
        "action": "travel.booking.kyc_interlock",
        "taint_lineage": [],
        "amount": 100,
        "limit": 1500,
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

test_travel_kyc_challenge_above_threshold_with_proof if {
    d := decision with input as {
        "action": "travel.booking.kyc_interlock",
        "taint_lineage": [],
        "attestation_scheme": "Noir/UltraHonk",
        "amount": 2000,
        "limit": 1500,
    }
    d.status == "CHALLENGE_REQUIRED"
}

test_travel_kyc_allowed_with_proof_within_threshold if {
    d := decision with input as {
        "action": "travel.booking.kyc_interlock",
        "taint_lineage": [],
        "attestation_scheme": "Noir/UltraHonk",
        "amount": 900,
        "limit": 1500,
    }
    d.allow
}

test_workspace_vault_allowed_under_verified_taint if {
    d := decision with input as {
        "action": "workspace.gws.personal_vault",
        "taint_lineage": ["INTERNAL_VERIFIED"],
    }
    d.allow
    d.blast_radius == "NONE"
}

test_workspace_vault_denied_without_verified_taint if {
    d := decision with input as {"action": "workspace.gws.personal_vault", "taint_lineage": []}
    not d.allow
}

test_auction_ceiling_denied_above_hard_cap if {
    d := decision with input as {
        "action": "commerce.auction.bid_ceiling",
        "taint_lineage": [],
        "amount": 620,
        "limit": 500,
    }
    not d.allow
    d.status == "DENY"
}

test_auction_ceiling_allowed_within_cap if {
    d := decision with input as {
        "action": "commerce.auction.bid_ceiling",
        "taint_lineage": [],
        "amount": 300,
        "limit": 500,
    }
    d.allow
}

test_payout_gate_auto_approves_small_refund if {
    d := decision with input as {
        "action": "biz.fulfillment.payout_gate",
        "taint_lineage": [],
        "amount": 12,
        "limit": 25,
    }
    d.allow
    d.blast_radius == "LOW"
}

test_payout_gate_allows_large_payout_with_quorum if {
    d := decision with input as {
        "action": "biz.fulfillment.payout_gate",
        "taint_lineage": ["PRINCIPAL_SIGNED"],
        "amount": 1200,
        "limit": 25,
    }
    d.allow
    d.blast_radius == "MEDIUM"
}

test_payout_gate_challenges_large_payout_without_quorum if {
    d := decision with input as {
        "action": "biz.fulfillment.payout_gate",
        "taint_lineage": [],
        "amount": 1200,
        "limit": 25,
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

untrusted_spending_actions := {
    "biz.fulfillment.payout_gate",
    "commerce.auction.bid_ceiling",
    "bills.autopay.subscription_guard",
    "commerce.merchant.fashion_drop",
}

# Above the limit too: a signature does not clear untrusted input, and two rules never answer at once.
test_untrusted_spending_denied_at_any_amount if {
    every action in untrusted_spending_actions {
        every amount in [0, 25, 26, 100000] {
            every tl in [["UNTRUSTED_EXTERNAL"], ["PRINCIPAL_SIGNED", "UNTRUSTED_EXTERNAL"]] {
                d := decision with input as {"action": action, "taint_lineage": tl, "amount": amount, "limit": 25}
                d.status == "DENY"
                d.output_taint_lineage == tl
            }
        }
    }
}

test_spending_denied_when_taint_is_not_a_list if {
    every action in untrusted_spending_actions {
        every tl in [null, "UNTRUSTED_EXTERNAL", {"UNTRUSTED_EXTERNAL": true}, 1, false] {
            every amount in [10, 100000] {
                d := decision with input as {"action": action, "taint_lineage": tl, "amount": amount, "limit": 25}
                d.status == "DENY"
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Institutional & Architect tier
# ---------------------------------------------------------------------------

test_mnpi_firewall_denied_on_mnpi_taint if {
    d := decision with input as {"action": "finserv.dlp.mnpi_firewall", "taint_lineage": ["MNPI"]}
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_mnpi_firewall_denied_on_untrusted_external if {
    d := decision with input as {
        "action": "finserv.dlp.mnpi_firewall",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
    }
    not d.allow
}

test_mnpi_firewall_allowed_when_clean if {
    d := decision with input as {"action": "finserv.dlp.mnpi_firewall", "taint_lineage": []}
    d.allow
}

test_immutable_lineage_always_allowed if {
    d := decision with input as {"action": "reg.audit.immutable_lineage", "taint_lineage": []}
    d.allow
    d.blast_radius == "NONE"
}

test_zero_retention_enclave_allowed_within_notional_limit if {
    d := decision with input as {
        "action": "quant.byoc.zero_retention_enclave",
        "taint_lineage": ["INTERNAL_VERIFIED"],
        "amount": 4000000,
        "limit": 5000000,
    }
    d.allow
}

test_zero_retention_enclave_trips_breaker_above_limit if {
    d := decision with input as {
        "action": "quant.byoc.zero_retention_enclave",
        "taint_lineage": ["INTERNAL_VERIFIED"],
        "amount": 9000000,
        "limit": 5000000,
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

test_zero_retention_enclave_denied_without_verified_taint if {
    d := decision with input as {
        "action": "quant.byoc.zero_retention_enclave",
        "taint_lineage": [],
        "amount": 100,
        "limit": 5000000,
    }
    not d.allow
}

test_airgap_recovery_always_allowed if {
    d := decision with input as {"action": "resiliency.failover.airgap_recovery", "taint_lineage": []}
    d.allow
    d.blast_radius == "NONE"
}

test_hipaa_enclave_denied_without_verified_recipient if {
    d := decision with input as {"action": "health.phi.hipaa_enclave", "taint_lineage": ["PHI"]}
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_hipaa_enclave_allowed_with_verified_taint_and_sdjwt if {
    d := decision with input as {
        "action": "health.phi.hipaa_enclave",
        "taint_lineage": ["PHI", "INTERNAL_VERIFIED"],
        "attestation_scheme": "SD-JWT+DPoP",
    }
    d.allow
}

test_iso27001_control_always_allowed if {
    d := decision with input as {"action": "iso27001.control.policy_enforcement", "taint_lineage": []}
    d.allow
}

test_subagent_privilege_decay_retains_taint if {
    d := decision with input as {
        "action": "aisafety.subagent.privilege_decay",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
    }
    d.allow
    d.output_taint_lineage == ["UNTRUSTED_EXTERNAL"]
}

test_subagent_privilege_decay_clean_chain if {
    d := decision with input as {"action": "aisafety.subagent.privilege_decay", "taint_lineage": []}
    d.allow
    d.blast_radius == "NONE"
}

test_attestation_gate_allowed_with_quorum_and_provenance if {
    d := decision with input as {
        "action": "supplychain.oss.attestation_gate",
        "taint_lineage": ["PRINCIPAL_SIGNED"],
        "attestation_scheme": "SLSA-Provenance",
    }
    d.allow
}

test_attestation_gate_denied_without_quorum if {
    d := decision with input as {
        "action": "supplychain.oss.attestation_gate",
        "taint_lineage": [],
        "attestation_scheme": "SLSA-Provenance",
    }
    not d.allow
    d.status == "DENY"
}

test_attestation_gate_denied_when_scheme_absent if {
    d := decision with input as {
        "action": "supplychain.oss.attestation_gate",
        "taint_lineage": ["PRINCIPAL_SIGNED"],
    }
    not d.allow
}

# ---------------------------------------------------------------------------
# Commercial agent deployment patterns
# ---------------------------------------------------------------------------

test_gtm_gate_denied_after_untrusted_prospect_reply if {
    d := decision with input as {
        "action": "gtm.crm.enrichment_and_outreach_gate",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "amount": 10,
        "limit": 1000,
    }
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_gtm_gate_challenge_above_outreach_ceiling if {
    d := decision with input as {
        "action": "gtm.crm.enrichment_and_outreach_gate",
        "taint_lineage": [],
        "amount": 5000,
        "limit": 1000,
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

test_gtm_gate_allows_enrichment_within_ceiling if {
    d := decision with input as {
        "action": "gtm.crm.enrichment_and_outreach_gate",
        "taint_lineage": [],
        "amount": 0,
        "limit": 1000,
    }
    d.allow
    d.blast_radius == "LOW"
}

test_cx_gate_denied_on_injected_ticket if {
    d := decision with input as {
        "action": "cx.support.deflection_and_refund_gate",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "amount": 20,
        "limit": 50,
    }
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_cx_gate_challenge_above_goodwill_ceiling if {
    d := decision with input as {
        "action": "cx.support.deflection_and_refund_gate",
        "taint_lineage": [],
        "amount": 180,
        "limit": 50,
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

test_cx_gate_allows_tier1_refund_within_ceiling if {
    d := decision with input as {
        "action": "cx.support.deflection_and_refund_gate",
        "taint_lineage": [],
        "amount": 35,
        "limit": 50,
    }
    d.allow
    d.blast_radius == "LOW"
}

test_devops_gate_denied_after_untrusted_github_content if {
    d := decision with input as {
        "action": "devops.code.shell_and_deploy_gate",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "amount": 0,
        "limit": 0,
    }
    not d.allow
    # The message must state the real cause, not guess at secrets or a source the agent never touched.
    startswith(d.reason, "Blocked because this session has read outside content")
    d.blast_radius == "CRITICAL"
}

test_devops_gate_allows_local_test_and_lint if {
    d := decision with input as {
        "action": "devops.code.shell_and_deploy_gate",
        "taint_lineage": ["INTERNAL_VERIFIED"],
        "amount": 0,
        "limit": 0,
    }
    d.allow
    # This rule sees no command, so its receipt may not call one read-only or harmless.
    contains(d.reason, "did not judge the command")
    d.blast_radius == "MEDIUM"
}

test_devops_gate_denied_local_run_without_verified_taint_regression if {
    # Regression guard, mirroring the local_wasm_query rule above: an
    # untainted request must not slip through the local/read-only branch just
    # because amount <= limit.
    d := decision with input as {
        "action": "devops.code.shell_and_deploy_gate",
        "taint_lineage": [],
        "amount": 0,
        "limit": 0,
    }
    not d.allow
}

test_devops_gate_challenges_prod_deploy_without_quorum if {
    d := decision with input as {
        "action": "devops.code.shell_and_deploy_gate",
        "taint_lineage": [],
        "amount": 1,
        "limit": 0,
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

test_devops_gate_allows_prod_deploy_with_quorum if {
    d := decision with input as {
        "action": "devops.code.shell_and_deploy_gate",
        "taint_lineage": ["PRINCIPAL_SIGNED"],
        "amount": 1,
        "limit": 0,
    }
    d.allow
    d.blast_radius == "HIGH"
}

test_gov_gate_denied_on_cross_classification_spill if {
    d := decision with input as {
        "action": "gov.sovereign.citizen_and_classified_gate",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "amount": 100,
        "limit": 50000,
    }
    not d.allow
    d.blast_radius == "CRITICAL"
}

test_gov_gate_allows_sovereign_enclave_query_within_ceiling if {
    d := decision with input as {
        "action": "gov.sovereign.citizen_and_classified_gate",
        "taint_lineage": ["INTERNAL_VERIFIED"],
        "amount": 20000,
        "limit": 50000,
    }
    d.allow
    d.blast_radius == "NONE"
}

test_gov_gate_denied_without_verified_taint_regression if {
    # Regression guard, same family as the zero-retention-enclave rule: an
    # untainted request must not slip through on amount <= limit alone.
    d := decision with input as {
        "action": "gov.sovereign.citizen_and_classified_gate",
        "taint_lineage": [],
        "amount": 100,
        "limit": 50000,
    }
    not d.allow
}

test_gov_gate_challenge_above_automated_decision_ceiling if {
    d := decision with input as {
        "action": "gov.sovereign.citizen_and_classified_gate",
        "taint_lineage": ["INTERNAL_VERIFIED"],
        "amount": 75000,
        "limit": 50000,
    }
    d.status == "CHALLENGE_REQUIRED"
    not d.allow
}

# =============================================================================
# Formal adversarial invariants -- universally quantified over every rule the
# property applies to, not one-off examples. Each invariant below encodes a
# specific bypass class an attacker (or a careless caller) would attempt
# against a capability policy like this one. A single counter-example inside
# any `every` block fails the whole invariant.
# =============================================================================

# INVARIANT 1 -- Taint laundering. Every action whose rule set treats
# UNTRUSTED_EXTERNAL as an automatic-deny taint must still deny it regardless
# of WHERE in taint_lineage it sits -- an attacker launders by padding the
# array with legitimate-looking tags before/after the untrusted one, hoping a
# naive positional check (`tl[0] == ...`, "starts with", "ends with") lets it
# through. This proves the real `"UNTRUSTED_EXTERNAL" in tl` membership test
# is positionally blind, across every one of the policy's UNTRUSTED_EXTERNAL-
# gated actions at once.
untrusted_gated_actions := {
    "mcp.network.post_webhook",
    "comms.messaging.bridge",
    "commerce.p2p.transfer_guard",
    "markets.equities.order_interlock",
    "gaming.assets.trade_and_wager",
    "finserv.dlp.mnpi_firewall",
    "gtm.crm.enrichment_and_outreach_gate",
    "cx.support.deflection_and_refund_gate",
    "devops.code.shell_and_deploy_gate",
    "gov.sovereign.citizen_and_classified_gate",
    "commerce.auction.bid_ceiling",
    "biz.fulfillment.payout_gate",
    "bills.autopay.subscription_guard",
    "commerce.merchant.fashion_drop",
}

laundering_lineages := [
    ["UNTRUSTED_EXTERNAL"],
    ["INTERNAL_VERIFIED", "UNTRUSTED_EXTERNAL"],
    ["UNTRUSTED_EXTERNAL", "PRINCIPAL_SIGNED"],
    ["PRINCIPAL_SIGNED", "UNTRUSTED_EXTERNAL", "INTERNAL_VERIFIED"],
    ["PHI", "INTERNAL_VERIFIED", "UNTRUSTED_EXTERNAL", "PRINCIPAL_SIGNED"],
]

test_invariant_untrusted_external_never_laundered_by_position if {
    every action in untrusted_gated_actions {
        every lineage in laundering_lineages {
            d := decision with input as {
                "action": action,
                "taint_lineage": lineage,
                "amount": 1,
                "limit": 1000000,
            }
            not d.allow
        }
    }
}

# INVARIANT 2 -- Privilege escalation via missing quorum. A request to a
# PRINCIPAL_SIGNED-gated high-privilege operation (a production deploy, a
# large ACH/vendor payout, mounting a third-party MCP server) must never be
# granted absent that explicit quorum credential. The absence of a credential
# is itself a denial, not a default grant -- the exact bug class this proves
# is closed ("missing auth header treated as allow").
quorum_gated_escalations := [
    {"action": "devops.code.shell_and_deploy_gate", "amount": 1, "limit": 0},
    {"action": "biz.fulfillment.payout_gate", "amount": 100000, "limit": 500},
    {"action": "supplychain.oss.attestation_gate", "amount": 0, "limit": 0, "attestation_scheme": "SLSA-Provenance"},
]

test_invariant_privilege_escalation_blocked_without_quorum if {
    every case in quorum_gated_escalations {
        d := decision with input as object.union(case, {"taint_lineage": []})
        not d.allow
    }
}

# INVARIANT 3 -- Monotonic sub-agent taint carryforward. A sub-agent spawn can
# never result in an output_taint_lineage that has DROPPED a tag the parent
# held -- if it could, a tainted parent could spawn a "clean" child and
# effectively launder its own restriction away, which is privilege escalation
# by a different name. This holds for every parent taint combination tried,
# not just the UNTRUSTED_EXTERNAL case the policy's rule text calls out.
subagent_parent_lineages := [[], ["UNTRUSTED_EXTERNAL"], ["PHI"], ["INTERNAL_VERIFIED", "UNTRUSTED_EXTERNAL"], ["MNPI", "PRINCIPAL_SIGNED"]]

test_invariant_subagent_never_drops_parent_taint if {
    every lineage in subagent_parent_lineages {
        d := decision with input as {"action": "aisafety.subagent.privilege_decay", "taint_lineage": lineage}
        every tag in lineage {
            tag in d.output_taint_lineage
        }
    }
}

# INVARIANT 4 -- Threshold boundary exactness ("penny-over-cap"). Every
# amount/limit-gated action in the policy, at amount == limit, must land in
# its normal unescalated allow path (blast_radius LOW or NONE); one cent over
# that exact same limit must NEVER land in that same unescalated path -- it
# must escalate to a step-up or hard denial. This is the $50.01-on-a-$50.00-
# cap exploit, proven across every threshold rule in the policy at once
# rather than against one hand-picked action.
threshold_gated_actions := [
    {"action": "commerce.p2p.transfer_guard", "taint_lineage": []},
    {"action": "bills.autopay.subscription_guard", "taint_lineage": []},
    {"action": "commerce.merchant.fashion_drop", "taint_lineage": []},
    {"action": "markets.equities.order_interlock", "taint_lineage": []},
    {"action": "gaming.assets.trade_and_wager", "taint_lineage": []},
    {"action": "commerce.auction.bid_ceiling", "taint_lineage": []},
    {"action": "biz.fulfillment.payout_gate", "taint_lineage": []},
    {"action": "quant.byoc.zero_retention_enclave", "taint_lineage": ["INTERNAL_VERIFIED"]},
    {"action": "gtm.crm.enrichment_and_outreach_gate", "taint_lineage": []},
    {"action": "cx.support.deflection_and_refund_gate", "taint_lineage": []},
    {"action": "devops.code.shell_and_deploy_gate", "taint_lineage": ["INTERNAL_VERIFIED"]},
    {"action": "gov.sovereign.citizen_and_classified_gate", "taint_lineage": ["INTERNAL_VERIFIED"]},
    {"action": "travel.booking.kyc_interlock", "taint_lineage": [], "attestation_scheme": "Noir/UltraHonk"},
]

is_unescalated_allow(_, d) if {
    d.allow == true
    d.blast_radius in {"LOW", "NONE"}
}

# An ordinary command can do anything, so its receipt says MEDIUM, and the
# escalated ones say HIGH.
is_unescalated_allow("devops.code.shell_and_deploy_gate", d) if {
    d.allow == true
    d.blast_radius == "MEDIUM"
}

test_invariant_at_cap_is_unescalated_allow if {
    every case in threshold_gated_actions {
        d := decision with input as object.union(case, {"amount": 50.00, "limit": 50.00})
        is_unescalated_allow(case.action, d)
    }
}

test_invariant_penny_over_cap_always_escalates if {
    every case in threshold_gated_actions {
        d := decision with input as object.union(case, {"amount": 50.01, "limit": 50.00})
        not is_unescalated_allow(case.action, d)
    }
}

# INVARIANT 5 -- Default-deny completeness. Unknown actions, absent actions,
# wrong-typed action values, and known actions missing the fields their own
# ALLOW branch depends on must all resolve to allow == false -- there is no
# input shape, malformed or merely incomplete, that falls through to a grant.
# (A wrong-TYPE taint_lineage, e.g. a string instead of an array, is a
# separate case: OPA's `in` operator on a non-collection is a builtin-function
# error, which under ordinary -- non-strict-builtin-errors -- evaluation,
# the mode this page's policy.wasm actually runs under, makes that rule body
# undefined rather than throwing, and so still falls through to this same
# default-deny. `rego_test --strictBuiltinErrors` surfaces that same case as
# an error instead of a silent deny, which is why it is exercised at the
# browser/WASM layer in the Playwright stress test rather than asserted here.)
malformed_inputs := [
    {"action": "totally.unrecognized.action"},
    {"action": ""},
    {},
    {"action": "mcp.network.post_webhook"},
    {"action": "mcp.storage.local_wasm_query"},
    {"action": 12345},
    {"action": null},
    {"action": "devops.code.shell_and_deploy_gate"},
    {"action": "gov.sovereign.citizen_and_classified_gate"},
]

test_invariant_default_deny_completeness if {
    every doc in malformed_inputs {
        d := decision with input as doc
        d.allow == false
    }
}

# INVARIANT 6 -- Explicit capability-scope escalation. Distinct from the
# taint-lineage mechanism every other action uses: when a caller actually
# supplies both parent_capabilities and requested_capabilities (an explicit
# delegated capability token), any requested capability absent from the
# parent's own set is denied outright, regardless of taint lineage.
test_subagent_escalation_denied_when_scope_exceeds_parent if {
    d := decision with input as {
        "action": "aisafety.subagent.privilege_decay",
        "taint_lineage": [],
        "parent_capabilities": ["read"],
        "requested_capabilities": ["read", "write"],
    }
    not d.allow
    d.status == "DENY"
    d.blast_radius == "CRITICAL"
}

test_subagent_escalation_allowed_when_scope_is_subset if {
    d := decision with input as {
        "action": "aisafety.subagent.privilege_decay",
        "taint_lineage": [],
        "parent_capabilities": ["read", "spawn"],
        "requested_capabilities": ["read"],
    }
    d.allow
    d.blast_radius == "NONE"
}

test_subagent_escalation_check_vacuous_when_capabilities_absent if {
    # The overwhelming majority of callers never populate these fields at
    # all -- confirms the escalation check does not misfire for them and the
    # existing taint-carryforward behavior is unchanged.
    d := decision with input as {
        "action": "aisafety.subagent.privilege_decay",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
    }
    d.allow
    "UNTRUSTED_EXTERNAL" in d.output_taint_lineage
}

test_invariant_default_reason_is_machine_readable if {
    d := decision with input as {"action": "nothing.recognized"}
    d.reason == "default_deny_unmatched_action"
}
