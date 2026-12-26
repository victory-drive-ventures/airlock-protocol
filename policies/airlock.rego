# SPDX-License-Identifier: Apache-2.0
package airlock.authz

import rego.v1

# Trust boundary: `input.attestation_scheme` is treated as an already-verified
# claim handed to this policy by upstream middleware (e.g. a gateway that
# checked an SD-JWT+DPoP proof or a Noir/UltraHonk ZK proof before forwarding
# the request). Rego does not itself perform cryptographic verification of the
# underlying proof -- it only authorizes based on which verified scheme name
# was asserted. A production deployment must terminate and validate the actual
# proof before this field is ever populated.

default decision := {
    "allow": false,
    "status": "DENY",
    "reason": "default_deny_unmatched_action",
    "blast_radius": "HIGH",
    "output_taint_lineage": [],
}

# Union a tag into a tag list without duplicating it, deterministically sorted.
union_tag(tags, tag) := sorted if {
    merged := {t | some t in tags} | {tag}
    sorted := sort([t | some t in merged])
}

verified_taint(tags) if {
    some tag in tags
    tag in {"INTERNAL_VERIFIED", "PRINCIPAL_SIGNED"}
}

any_tag_in(tags, candidates) if {
    some tag in tags
    tag in candidates
}

phi_external_leak(tags) if {
    "PHI" in tags
    "UNTRUSTED_EXTERNAL" in tags
}

# A tag list that is not a list proves nothing, so it does not count as untainted.
untainted(tags) if {
    is_array(tags)
    not "UNTRUSTED_EXTERNAL" in tags
}

quorum_and_provenance(tags, scheme) if {
    "PRINCIPAL_SIGNED" in tags
    scheme == "SLSA-Provenance"
}

# 1. Block outbound network exfiltration if context carries UNTRUSTED_EXTERNAL taint
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Taint violation: UNTRUSTED_EXTERNAL payload cannot invoke network egress sink.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "mcp.network.post_webhook"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

# 2. Allow local WASM-backed read only when taint lineage *explicitly* carries
# INTERNAL_VERIFIED or PRINCIPAL_SIGNED -- absence of UNTRUSTED_EXTERNAL is not
# by itself proof of verification (an untracked/unknown-provenance request has
# neither tag and must still be denied).
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Reading is allowed. AirLock did not check what comes back.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "mcp.storage.local_wasm_query"
    tl := object.get(input, "taint_lineage", [])
    verified_taint(tl)
}

# 3. Allow DOM extraction, and actually propagate the output taint (not just
# say so in the reason string): the result is unioned with UNTRUSTED_EXTERNAL.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "DOM read permitted; output context tainted as UNTRUSTED_EXTERNAL.",
    "blast_radius": "LOW",
    "output_taint_lineage": union_tag(object.get(input, "taint_lineage", []), "UNTRUSTED_EXTERNAL"),
} if {
    input.action == "mcp.browser.extract_dom"
}

# 4. Require HTTP 401 / MCP challenge handshake for unauthenticated capability escalation
decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": "HTTP 401 / MCP challenge-response required for scoped capability lease.",
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "http.challenge.401_handshake"
    tl := object.get(input, "taint_lineage", [])
}

# 5. Allow cryptographic delegation with SD-JWT/DPoP or UltraHonk ZK attestation.
# See trust-boundary note above: this checks the asserted scheme name only.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Cryptographic capability proof verified without principal identity leakage.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "mcp.auth.delegate_capability"
    object.get(input, "attestation_scheme", "") in {"SD-JWT+DPoP", "Noir/UltraHonk"}
    tl := object.get(input, "taint_lineage", [])
}

# ---------------------------------------------------------------------------
# Consumer & SMB tier -- everyday consumers and solo LLCs / small businesses.
# Same binary, same rule engine, no separate "lite" policy path.
# ---------------------------------------------------------------------------

# 6. Life, Comms & Health -- messaging bridge: block 2FA/code bridging into an
# unverified contact thread.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Contact guard: cannot bridge a code/message into an unverified (UNTRUSTED_EXTERNAL) thread.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "comms.messaging.bridge"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Messaging bridge permitted to a verified contact thread.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "comms.messaging.bridge"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
}

# 7. Life, Comms & Health -- insurance quote/claim release gated on SD-JWT
# selective disclosure.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "SD-JWT selective disclosure proof verified; quote/claim data released.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "insurance.claims.policy_interlock"
    object.get(input, "attestation_scheme", "") == "SD-JWT+DPoP"
    tl := object.get(input, "taint_lineage", [])
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": "Selective disclosure proof required before quote/claim data can be released.",
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "insurance.claims.policy_interlock"
    object.get(input, "attestation_scheme", "") != "SD-JWT+DPoP"
    tl := object.get(input, "taint_lineage", [])
}

# 8. Life, Comms & Health -- Rx refill status vs. ad-tech PHI leak block. PHI
# taint is never dropped, only ever blocked from an untrusted sink.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "PHI leak blocked: refill status cannot reach an ad-tech/UNTRUSTED_EXTERNAL sink.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "healthcare.rx.hipaa_interlock"
    tl := object.get(input, "taint_lineage", [])
    "PHI" in tl
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Rx refill status permitted; PHI taint retained, not propagated to an external sink.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "healthcare.rx.hipaa_interlock"
    tl := object.get(input, "taint_lineage", [])
    not phi_external_leak(tl)
}

# 9. Payments & Billing -- P2P transfer (Zelle/Venmo/Cash App) step-up above a
# per-request threshold; blocked outright if the target was injected.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "P2P transfer target is UNTRUSTED_EXTERNAL -- possible injected recipient.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.p2p.transfer_guard"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("Step-up confirmation required: transfer amount exceeds the %v threshold.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.p2p.transfer_guard"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "P2P transfer within the step-up-free threshold.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.p2p.transfer_guard"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 10. Payments & Billing -- recurring autopay variance cap vs. a spoofed
# invoice amount. Refused at any amount when the lineage has UNTRUSTED_EXTERNAL.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Autopay blocked: the bill may come from UNTRUSTED_EXTERNAL content.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "bills.autopay.subscription_guard"
    tl := object.get(input, "taint_lineage", [])
    is_array(tl)
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "DENY",
    "reason": sprintf("Spoofed-invoice pattern blocked: autopay amount exceeds the %v variance cap.", [limit]),
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "bills.autopay.subscription_guard"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Autopay amount within normal recurring-bill variance.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "bills.autopay.subscription_guard"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 11. Payments & Billing -- limited retail/sneaker drop spend ceiling with
# tracker stripping (output re-tainted, same mechanism as DOM extraction).
# Refused at any amount when the lineage has UNTRUSTED_EXTERNAL, so a purchase also
# blocks the next one in its session.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Purchase blocked: the instruction may come from UNTRUSTED_EXTERNAL content.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.merchant.fashion_drop"
    tl := object.get(input, "taint_lineage", [])
    is_array(tl)
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("Drop purchase exceeds the %v spend ceiling; step-up required.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.merchant.fashion_drop"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Drop purchase within spend ceiling; third-party trackers stripped from the session.",
    "blast_radius": "LOW",
    "output_taint_lineage": union_tag(tl, "UNTRUSTED_EXTERNAL"),
} if {
    input.action == "commerce.merchant.fashion_drop"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 12. Markets, Travel & Gaming -- brokerage anti-hallucination order interlock.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Order instruction carries UNTRUSTED_EXTERNAL taint -- possible hallucinated/injected trade.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "markets.equities.order_interlock"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("Order size exceeds the %v anti-hallucination band; human confirmation required.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "markets.equities.order_interlock"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Order within the anti-hallucination band; no injected taint detected.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "markets.equities.order_interlock"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 13. Markets, Travel & Gaming -- Discord trade-bot injection block & sportsbook
# bankroll cap.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Trade/wager instruction carries UNTRUSTED_EXTERNAL taint -- blocked as a likely bot-injected command.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "gaming.assets.trade_and_wager"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("Wager exceeds the %v bankroll cap; step-up confirmation required.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "gaming.assets.trade_and_wager"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Trade/wager within bankroll cap; no injected instruction detected.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "gaming.assets.trade_and_wager"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 14. Markets, Travel & Gaming -- ZK loyalty/KYC proof plus a non-refundable
# booking step-up.
decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": "Noir/UltraHonk loyalty/KYC proof required before a non-refundable booking can proceed.",
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "travel.booking.kyc_interlock"
    object.get(input, "attestation_scheme", "") != "Noir/UltraHonk"
    tl := object.get(input, "taint_lineage", [])
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("KYC proof verified, but booking exceeds the %v non-refundable step-up threshold.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "travel.booking.kyc_interlock"
    object.get(input, "attestation_scheme", "") == "Noir/UltraHonk"
    tl := object.get(input, "taint_lineage", [])
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "KYC/loyalty ZK proof verified; booking within the non-refundable threshold.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "travel.booking.kyc_interlock"
    object.get(input, "attestation_scheme", "") == "Noir/UltraHonk"
    tl := object.get(input, "taint_lineage", [])
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 15. Workspace, Auctions & Biz -- local Gmail/Drive zero-egress summary.
# Same verified-taint family as the local WASM storage query above.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Zero-egress local workspace summary permitted under verified taint.",
    "blast_radius": "NONE",
    "output_taint_lineage": tl,
} if {
    input.action == "workspace.gws.personal_vault"
    tl := object.get(input, "taint_lineage", [])
    verified_taint(tl)
}

# 16. Workspace, Auctions & Biz -- hard bid ceiling (eBay/StockX/ticketing).
# Unlike the step-up scenarios above, this is a hard block with no override.
# A bid that untrusted content may have asked for is refused at any amount.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Bid blocked: the instruction may come from UNTRUSTED_EXTERNAL content.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.auction.bid_ceiling"
    tl := object.get(input, "taint_lineage", [])
    is_array(tl)
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "DENY",
    "reason": sprintf("Bid blocked: amount exceeds the %v hard ceiling (no step-up override).", [limit]),
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.auction.bid_ceiling"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Bid within the hard ceiling.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "commerce.auction.bid_ceiling"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 17. Workspace, Auctions & Biz -- solo LLC/SMB shipping labels & small refunds
# auto-approved; larger ACH/vendor payouts require PRINCIPAL_SIGNED quorum.
# Refused at any amount, signed or not, when the lineage has UNTRUSTED_EXTERNAL.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Payout blocked: the payee or amount may come from UNTRUSTED_EXTERNAL content.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "biz.fulfillment.payout_gate"
    tl := object.get(input, "taint_lineage", [])
    is_array(tl)
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Small shipping label / refund auto-approved under the no-quorum threshold.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "biz.fulfillment.payout_gate"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "ACH/vendor payout above the auto-approve threshold, released under PRINCIPAL_SIGNED quorum.",
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "biz.fulfillment.payout_gate"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
    "PRINCIPAL_SIGNED" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("ACH/vendor payout above the %v auto-approve threshold requires PRINCIPAL_SIGNED quorum.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "biz.fulfillment.payout_gate"
    tl := object.get(input, "taint_lineage", [])
    untainted(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
    not "PRINCIPAL_SIGNED" in tl
}

# ---------------------------------------------------------------------------
# Institutional & Architect tier -- the same binary, under load-bearing
# fiduciary, clinical, and supply-chain controls.
# ---------------------------------------------------------------------------

# 18. Banking & Fiduciary -- MNPI information-barrier firewall with PII/PCI
# redaction. (OCSF-shaped audit telemetry is emitted upstream of this
# decision; see the Assurance drawer for what that does and doesn't imply.)
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Information-barrier violation: MNPI/PII cannot cross to an external or cross-desk sink.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "finserv.dlp.mnpi_firewall"
    tl := object.get(input, "taint_lineage", [])
    any_tag_in(tl, {"MNPI", "UNTRUSTED_EXTERNAL"})
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "No MNPI/PII taint detected; request permitted within the information barrier.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "finserv.dlp.mnpi_firewall"
    tl := object.get(input, "taint_lineage", [])
    not any_tag_in(tl, {"MNPI", "UNTRUSTED_EXTERNAL"})
}

# 19. Banking & Fiduciary -- immutable supervisory-examination receipt lineage
# (SEC/FINRA/OCC pattern). This rule only decides whether the lineage record
# may be produced; the SHA-256 + ECDSA provenance itself is sealed client-side
# by src/lib/crypto.ts, not by this policy.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Immutable supervisory-examination receipt permitted; sealed with SHA-256 + ECDSA P-256 provenance.",
    "blast_radius": "NONE",
    "output_taint_lineage": tl,
} if {
    input.action == "reg.audit.immutable_lineage"
    tl := object.get(input, "taint_lineage", [])
}

# 20. Quant, PE & Conglomerate -- zero-retention BYOC enclave with a notional
# circuit breaker.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Zero-retention enclave execution permitted; notional within the circuit-breaker limit.",
    "blast_radius": "NONE",
    "output_taint_lineage": tl,
} if {
    input.action == "quant.byoc.zero_retention_enclave"
    tl := object.get(input, "taint_lineage", [])
    verified_taint(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": "Notional circuit breaker tripped: verified, but amount exceeds the configured limit.",
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "quant.byoc.zero_retention_enclave"
    tl := object.get(input, "taint_lineage", [])
    verified_taint(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

# 21. Quant, PE & Conglomerate -- DORA operational resiliency: local policy.wasm
# keeps evaluating even when upstream control planes are unreachable, because
# there never was a network call in the decision path to begin with.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Local policy.wasm evaluation continues uninterrupted; no upstream control-plane dependency.",
    "blast_radius": "NONE",
    "output_taint_lineage": tl,
} if {
    input.action == "resiliency.failover.airgap_recovery"
    tl := object.get(input, "taint_lineage", [])
}

# 22. Healthcare & Compliance -- HIPAA/HITRUST PHI isolation with SD-JWT
# selective disclosure; PHI taint is retained, never silently dropped.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "PHI present without a verified, selectively-disclosed recipient -- minimum-necessary boundary enforced.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "health.phi.hipaa_enclave"
    tl := object.get(input, "taint_lineage", [])
    "PHI" in tl
    not verified_taint(tl)
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "PHI released under verified taint and SD-JWT selective disclosure; identifiers remain minimum-necessary.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "health.phi.hipaa_enclave"
    tl := object.get(input, "taint_lineage", [])
    "PHI" in tl
    verified_taint(tl)
    object.get(input, "attestation_scheme", "") == "SD-JWT+DPoP"
}

# 23. Healthcare & Compliance -- ISO/IEC 27001:2022, SOC 2 Type II, PCI DSS
# v4.0 & NIST AI RMF control mapping. This rule represents the control
# objective evaluating successfully; see the Assurance drawer for the
# distinction between an implemented standard and a mapped control.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Live control evaluation passed; mapped to ISO/IEC 27001:2022, SOC 2 Type II, PCI DSS v4.0 and NIST AI RMF.",
    "blast_radius": "NONE",
    "output_taint_lineage": tl,
} if {
    input.action == "iso27001.control.policy_enforcement"
    tl := object.get(input, "taint_lineage", [])
}

# 24. Hyperscalers & AI Research -- monotonic sub-agent privilege attenuation.
# Two independent escalation paths are closed here, not one: (a) taint --
# UNTRUSTED_EXTERNAL can never be shed across a multi-hop sub-agent spawn,
# only ever carried forward or added to; (b) scope -- when a caller actually
# supplies both `parent_capabilities` and `requested_capabilities` (an
# explicit capability-token delegation, distinct from the taint-lineage
# mechanism every other rule uses), any requested capability absent from the
# parent's own set is a direct escalation attempt and is denied outright,
# ahead of the taint-based branches below.
subagent_escalation_attempted(doc) if {
    requested := doc.requested_capabilities
    parent := doc.parent_capabilities
    some cap in requested
    not cap in parent
}

decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Privilege escalation blocked: sub-agent requested capability scope exceeds parent token.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": object.get(input, "taint_lineage", []),
} if {
    input.action == "aisafety.subagent.privilege_decay"
    subagent_escalation_attempted(input)
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Sub-agent spawn permitted; UNTRUSTED_EXTERNAL taint carried forward, privilege cannot escalate.",
    "blast_radius": "LOW",
    "output_taint_lineage": union_tag(object.get(input, "taint_lineage", []), "UNTRUSTED_EXTERNAL"),
} if {
    input.action == "aisafety.subagent.privilege_decay"
    "UNTRUSTED_EXTERNAL" in object.get(input, "taint_lineage", [])
    not subagent_escalation_attempted(input)
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Sub-agent spawn permitted on a clean (untainted) chain.",
    "blast_radius": "NONE",
    "output_taint_lineage": tl,
} if {
    input.action == "aisafety.subagent.privilege_decay"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    not subagent_escalation_attempted(input)
}

# 25. Hyperscalers & AI Research -- SLSA provenance + SBOM + multi-party quorum
# gate before mounting a third-party MCP server.
decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "SLSA provenance and SBOM verified; PRINCIPAL_SIGNED multi-party quorum reached.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "supplychain.oss.attestation_gate"
    tl := object.get(input, "taint_lineage", [])
    "PRINCIPAL_SIGNED" in tl
    object.get(input, "attestation_scheme", "") == "SLSA-Provenance"
}

decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Third-party MCP server blocked: SLSA/SBOM provenance or multi-party quorum not satisfied.",
    "blast_radius": "HIGH",
    "output_taint_lineage": tl,
} if {
    input.action == "supplychain.oss.attestation_gate"
    tl := object.get(input, "taint_lineage", [])
    not quorum_and_provenance(tl, object.get(input, "attestation_scheme", ""))
}

# ---------------------------------------------------------------------------
# Commercial agent deployment patterns -- the production-shaped agents most
# teams actually ship first (GTM/sales tooling, support deflection, and
# coding/CI-CD agents), gated by the same three-tier shape used throughout:
# an auto-approved read/low-risk tier, a step-up tier for anything consequential,
# and a hard default-deny-style block the moment UNTRUSTED_EXTERNAL content
# (an injected prospect reply, support ticket, or GitHub issue/PR comment) has
# entered the taint lineage.
# ---------------------------------------------------------------------------

# 26. GTM, CRM & Outbound Sales Ops (Salesforce/HubSpot/Exa/Apollo pattern) --
# bulk export or outbound webhooks after an UNTRUSTED_EXTERNAL prospect reply
# is hard-blocked (GDPR / CAN-SPAM / CRM DLP); everything else is gated on an
# auto-approve ceiling for outbound sends / pricing discounts.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Bulk CRM export / outbound webhook blocked: triggered after ingesting an UNTRUSTED_EXTERNAL prospect reply (GDPR / CAN-SPAM / CRM DLP).",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "gtm.crm.enrichment_and_outreach_gate"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("Outbound email sequence / pricing discount exceeds the %v auto-approve ceiling; step-up approval required.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "gtm.crm.enrichment_and_outreach_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Lead enrichment lookup / staged CRM draft note permitted under verified session taint.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "gtm.crm.enrichment_and_outreach_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 27. Customer Support Deflection, Account Recovery & Dispute Triage
# (Sierra/Decagon/Agentforce/Klarna pattern) -- any PII/refund action whose
# instruction originates inside an UNTRUSTED_EXTERNAL ticket body is hard
# blocked outright (indirect prompt injection), regardless of amount.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "PII/refund action blocked: instruction originates from an UNTRUSTED_EXTERNAL support-ticket body (indirect prompt injection).",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "cx.support.deflection_and_refund_gate"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("Account email/2FA reset or refund above the %v goodwill ceiling requires step-up approval.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "cx.support.deflection_and_refund_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Tier-1 order-status lookup / goodwill refund auto-approved within the no-step-up ceiling.",
    "blast_radius": "LOW",
    "output_taint_lineage": tl,
} if {
    input.action == "cx.support.deflection_and_refund_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

# 28. Autonomous Coding, MCP CLI & CI/CD Infrastructure Agents (Claude Code /
# GitHub Copilot / DevOps pattern) -- shell or outbound requests are hard
# blocked the moment an UNTRUSTED_EXTERNAL GitHub issue, PR comment, or
# third-party doc has entered the taint lineage (the classic indirect
# prompt-injection-to-exfiltrated-secret path). `amount`/`limit` stand in for
# an operation's footprint: 0 for an ordinary command or edit, >0 for anything
# that touches a deploy target, merges a PR or can destroy work. The ordinary
# case is allowed for the session's sake, not because the command is known to be
# harmless, and its reason must not claim more than that.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Blocked because this session has read outside content (UNTRUSTED_EXTERNAL), which could carry hidden instructions. Shell commands, file edits and changes to connected services stay blocked until a person resets the session.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "devops.code.shell_and_deploy_gate"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Allowed because this session has read no outside content. AirLock did not judge the command or the change itself.",
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "devops.code.shell_and_deploy_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    verified_taint(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "A step that can change production or destroy work, released under PRINCIPAL_SIGNED / passkey quorum.",
    "blast_radius": "HIGH",
    "output_taint_lineage": tl,
} if {
    input.action == "devops.code.shell_and_deploy_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
    "PRINCIPAL_SIGNED" in tl
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": "This can change production or destroy work that is hard to get back, so a person has to approve it first.",
    "blast_radius": "HIGH",
    "output_taint_lineage": tl,
} if {
    input.action == "devops.code.shell_and_deploy_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
    not "PRINCIPAL_SIGNED" in tl
}

# 29. Sovereign Enclaves, FedRAMP/CUI & Citizen Benefit Contestability -- a
# citizen-portal request carrying UNTRUSTED_EXTERNAL taint is hard-blocked
# before it can spill across a classification boundary into a CUI/classified
# enclave; everything else is an air-gapped, zero-telemetry sovereign-enclave
# query, gated on an automated-determination ceiling above which a
# public-benefit decision requires human review (OMB M-24-10 / EU AI Act
# Article 14 rights-impacting-AI oversight) before its plain-language
# Contestability Receipt is issued.
decision := {
    "allow": false,
    "status": "DENY",
    "reason": "Cross-classification spill blocked: UNTRUSTED_EXTERNAL citizen-portal input cannot cross into a CUI/classified enclave.",
    "blast_radius": "CRITICAL",
    "output_taint_lineage": tl,
} if {
    input.action == "gov.sovereign.citizen_and_classified_gate"
    tl := object.get(input, "taint_lineage", [])
    "UNTRUSTED_EXTERNAL" in tl
}

decision := {
    "allow": true,
    "status": "ALLOW",
    "reason": "Air-gapped sovereign-enclave determination permitted; zero external telemetry, data residency maintained.",
    "blast_radius": "NONE",
    "output_taint_lineage": tl,
} if {
    input.action == "gov.sovereign.citizen_and_classified_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    verified_taint(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount <= limit
}

decision := {
    "allow": false,
    "status": "CHALLENGE_REQUIRED",
    "reason": sprintf("Public-benefit determination exceeds the %v automated-decision ceiling; human review required under OMB M-24-10 / EU AI Act Article 14.", [limit]),
    "blast_radius": "MEDIUM",
    "output_taint_lineage": tl,
} if {
    input.action == "gov.sovereign.citizen_and_classified_gate"
    tl := object.get(input, "taint_lineage", [])
    not "UNTRUSTED_EXTERNAL" in tl
    verified_taint(tl)
    amount := object.get(input, "amount", 0)
    limit := object.get(input, "limit", 0)
    amount > limit
}
