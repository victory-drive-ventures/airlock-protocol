# SPDX-License-Identifier: Apache-2.0
# AIRLOCK-WIRE-v2.2 governance policies (Apache-2.0). Same package and
# Decision shape as airlock_primitives.rego; fail-closed object.get reads and
# ordered else-chains that end in a final branch.
#
#   marking_decision         may data with these markings (PHI, PCI, CUI,
#                            ITAR/USML, EAR) go to this model endpoint?
#                            Otherwise CHALLENGE_REQUIRED with a downgrade to
#                            a 127.0.0.1 local model.                    (§8.3)
#   tool_decision            default-deny per-tool pinning (JSON-RPC method,
#                            argument-schema digest, recipients), autonomy
#                            tiers A1..A5, hard block on D4 self-modification,
#                            step-up for state-mutating "commit" verbs.  (§8.4)
#   ssrf_decision            no metadata IPs, .local/.internal, or unlisted
#                            loopback ports.                              (§8.5)
#   delegation_decision      per-action, single-use workload delegation. (§8.5)
#   preflight_decision       bounded verdict + confidence before signing. (§8.6)
#   mlbom_decision           CycloneDX ML-BOM supply-chain gate.          (§8.7)
#   receipt_envelope_decision  attestation alg / epoch pinning.          (§8.2)
#
# As everywhere in Airlock, Rego verifies no signature: the PEP verifies
# (src/wire/governance.ts, src/wire/attestation.ts) and hands in booleans.
package airlock.primitives

import rego.v1

challenge(code, reason, radius) := result(false, "CHALLENGE_REQUIRED", code, reason, radius)

str(path) := v if {
	v := object.get(input, path, null)
	is_string(v)
} else := ""

flag(path) if object.get(input, path, false) == true

# ---------------------------------------------------------------- §8.3 markings

marking_rules := {
	"PHI": {"local_only": false, "endpoint_flag": "baa"},
	"PCI": {"local_only": false, "endpoint_flag": "pci_dss"},
	"CUI": {"local_only": false, "endpoint_flag": "fedramp_moderate"},
	"EAR": {"local_only": false, "endpoint_flag": "us_persons_only"},
	"ITAR": {"local_only": true, "endpoint_flag": "never"},
	"USML": {"local_only": true, "endpoint_flag": "never"},
}

markings := m if {
	m := object.get(input, "markings", null)
	is_array(m)
	every x in m {
		is_string(x)
	}
} else := ["__invalid__"]

unknown_markings := {x | some x in markings; x != "NONE"; not marking_rules[x]}

endpoint_local if {
	input.endpoint.kind in {"loopback", "webgpu"}
	object.get(input, ["endpoint", "host"], "127.0.0.1") == "127.0.0.1"
}

endpoint_us if object.get(input, ["endpoint", "region"], "") in {"us", "us-gov"}

endpoint_ok_for(x) if endpoint_local

endpoint_ok_for(x) if {
	rule := marking_rules[x]
	not rule.local_only
	endpoint_us
	flag(["endpoint", "approved"])
	flag(["endpoint", "attestations", rule.endpoint_flag])
}

endpoint_ok_for("NONE") if flag(["endpoint", "approved"])

blocked_markings := {x | some x in markings; not endpoint_ok_for(x)}

marking_decision := deny("marking_invalid", "Markings must be a list of strings.", "HIGH") if {
	"__invalid__" in markings
} else := deny("marking_unknown", "Unknown data marking; refusing to route.", "HIGH") if {
	count(unknown_markings) > 0
} else := deny("marking_endpoint_missing", "No model endpoint described.", "HIGH") if {
	not is_object(object.get(input, "endpoint", null))
} else := allow("marking_endpoint_ok", "Every marking is allowed at this endpoint.", "LOW") if {
	count(blocked_markings) == 0
} else := challenge("marking_downgrade_local", "Marked data may not leave for this endpoint; downgrade the session to a 127.0.0.1 local model.", "HIGH")

# ---------------------------------------------------------------- §8.4 tools

autonomy_rank := {"A1": 1, "A2": 2, "A3": 3, "A4": 4, "A5": 5}

commit_verbs := {"commit", "submit", "transfer", "publish", "send", "delete", "merge", "deploy"}

# D4: what an agent may never rewrite about its own controls.
self_mod_patterns := [
	`(?i)\.rego$`,
	`(?i)(^|/)\.?mcp(\.json|_config|-config|/)`,
	`(?i)(^|/)(claude_desktop_config|settings(\.local)?)\.json$`,
	`(?i)(^|/)(skills?|\.claude)/`,
	`(?i)(^|/)\.semgrep`,
]

self_modifying if {
	some t in object.get(input, ["call", "targets"], [])
	is_string(t)
	some p in self_mod_patterns
	regex.match(p, t)
}

tool_pin := p if {
	p := object.get(input, ["pins", str(["call", "tool"])], null)
	is_object(p)
} else := null

recipients_ok if {
	rs := object.get(input, ["call", "recipients"], [])
	is_array(rs)
	allowed := object.get(tool_pin, "recipients", [])
	every r in rs {
		r in allowed
	}
}

verb := lower(str(["call", "verb"]))

tool_decision := deny("tool_method_not_tools_call", "Only JSON-RPC tools/call is admitted.", "HIGH") if {
	str(["call", "method"]) != "tools/call"
} else := deny("tool_self_modification", "D4: an agent may not modify its own Rego, MCP config, skills or guard rules.", "CRITICAL") if {
	self_modifying
} else := deny("tool_not_pinned", "Default deny: tool is not pinned.", "HIGH") if {
	tool_pin == null
} else := deny("tool_schema_mismatch", "Arguments do not match the pinned schema digest.", "HIGH") if {
	str(["call", "args_schema_sha256"]) != object.get(tool_pin, "args_schema_sha256", "-")
} else := deny("tool_args_invalid", "Arguments failed schema validation.", "HIGH") if {
	not flag(["call", "args_valid"])
} else := deny("tool_recipient_not_allowed", "A recipient is outside the tool's allowlist.", "CRITICAL") if {
	not recipients_ok
} else := deny("tool_autonomy_exceeded", "Tool's autonomy tier exceeds the session's grant.", "HIGH") if {
	not autonomy_rank[object.get(tool_pin, "tier", "")]
} else := deny("tool_autonomy_exceeded", "Tool's autonomy tier exceeds the session's grant.", "HIGH") if {
	not autonomy_rank[str(["session", "max_tier"])]
} else := deny("tool_autonomy_exceeded", "Tool's autonomy tier exceeds the session's grant.", "HIGH") if {
	autonomy_rank[tool_pin.tier] > autonomy_rank[str(["session", "max_tier"])]
} else := deny("tool_a5_forbidden", "A5 (self-modifying) tools never run autonomously.", "CRITICAL") if {
	tool_pin.tier == "A5"
} else := challenge("tool_commit_step_up", "State-mutating external call: draft only until a hardware-key step-up approves the commit.", "HIGH") if {
	verb in commit_verbs
	not flag(["step_up", "verified"])
} else := allow("tool_admitted", "Pinned tool within the session's autonomy tier.", "LOW")

# ---------------------------------------------------------------- §8.5 SSRF + delegation

ssrf_host := lower(str(["target", "host"]))

metadata_hosts := {"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"}

ssrf_decision := deny("ssrf_host_missing", "No target host.", "HIGH") if {
	ssrf_host == ""
} else := deny("ssrf_metadata", "Cloud metadata endpoints are never reachable.", "CRITICAL") if {
	ssrf_host in metadata_hosts
} else := deny("ssrf_link_local", "Link-local addresses are never reachable.", "CRITICAL") if {
	startswith(ssrf_host, "169.254.")
} else := deny("ssrf_private_suffix", ".local and .internal names are never reachable.", "HIGH") if {
	some s in [".local", ".internal"]
	endswith(ssrf_host, s)
} else := deny("ssrf_localhost_name", "Use 127.0.0.1, not localhost.", "HIGH") if {
	ssrf_host in {"localhost", "::1", "[::1]", "0.0.0.0"}
} else := deny("ssrf_loopback_port", "Loopback port is not on the allowlist.", "HIGH") if {
	startswith(ssrf_host, "127.")
	not object.get(input, ["target", "port"], null) in object.get(input, "allowed_loopback_ports", [])
} else := deny("ssrf_unresolved", "Resolved address was not checked.", "HIGH") if {
	not startswith(ssrf_host, "127.")
	not flag(["target", "resolved_public"])
} else := allow("ssrf_ok", "Target is a public host or an allowed loopback port.", "LOW")

delegation_decision := deny("delegation_missing", "Every tools/call needs its own delegation claim.", "HIGH") if {
	not is_object(object.get(input, "delegation", null))
} else := deny("delegation_unverified", "Delegation claim did not verify.", "HIGH") if {
	not flag(["delegation", "verified"])
} else := deny("delegation_replayed", "Delegation claims are single-use.", "CRITICAL") if {
	not flag(["delegation", "first_use"])
} else := deny("delegation_not_bound", "Claim is bound to a different tool, tab or file.", "CRITICAL") if {
	not flag(["delegation", "bound_to_call"])
} else := deny("delegation_static_credential", "Static maker credentials are not accepted.", "CRITICAL") if {
	flag(["delegation", "static_credential"])
} else := allow("delegation_ok", "Single-use claim bound to this call.", "LOW")

# ---------------------------------------------------------------- §8.6 pre-flight gate

preflight_verdict := v if {
	v := object.get(input, ["preflight", "verdict"], null)
	v in {"ALLOW", "ESCALATE", "QUARANTINE"}
} else := "INVALID"

preflight_confidence_ok if {
	c := object.get(input, ["preflight", "confidence"], null)
	t := object.get(input, ["preflight", "threshold"], null)
	is_number(c)
	is_number(t)
	t >= 0.5
	t <= 1
	c >= t
	c <= 1
}

preflight_decision := deny("preflight_invalid", "Pre-flight verdict must be ALLOW, ESCALATE or QUARANTINE.", "HIGH") if {
	preflight_verdict == "INVALID"
} else := deny("preflight_quarantine", "Pre-flight classifier quarantined the call.", "CRITICAL") if {
	preflight_verdict == "QUARANTINE"
} else := challenge("preflight_escalate", "Escalate: a Signed Escalation Brief goes to a human.", "HIGH") if {
	preflight_verdict == "ESCALATE"
} else := challenge("preflight_low_confidence", "Confidence below threshold; escalate with a Signed Escalation Brief.", "HIGH") if {
	not preflight_confidence_ok
} else := allow("preflight_ok", "Pre-flight verdict ALLOW above threshold.", "LOW")

# ---------------------------------------------------------------- §8.7 ML-BOM gate

vex_blocking := {"exploitable", "in_triage", "affected"}

component_problem(c) := "unsigned" if {
	object.get(c, "signed", false) != true
} else := "unpinned" if {
	not regex.match(`^[0-9a-f]{64}$`, object.get(c, "sha256", ""))
} else := "digest_mismatch" if {
	object.get(c, "digest_verified", false) != true
} else := "too_new" if {
	age := object.get(c, "age_days", null)
	not is_number(age)
} else := "too_new" if {
	c.age_days < 30
} else := "vex" if {
	object.get(c, "vex_state", "unknown") in vex_blocking
} else := "vex" if {
	not object.get(c, "vex_state", null) in {"not_affected", "fixed", "false_positive", "none"}
} else := "purl" if {
	c.kind == "model"
	not startswith(object.get(c, "purl", ""), "pkg:huggingface/")
} else := ""

mlbom_components := c if {
	c := object.get(input, ["mlbom", "components"], null)
	is_array(c)
	count(c) > 0
} else := []

mlbom_problems := {[object.get(c, "purl", "?"), p] |
	some c in mlbom_components
	p := component_problem(c)
	p != ""
}

mlbom_override if {
	flag(["override", "hardware_key_verified"])
	flag(["override", "covers_bom"])
}

mlbom_decision := deny("mlbom_missing", "No CycloneDX ML-BOM components.", "HIGH") if {
	count(mlbom_components) == 0
} else := deny("mlbom_format", "Not a CycloneDX ML-BOM.", "HIGH") if {
	str(["mlbom", "bomFormat"]) != "CycloneDX"
} else := allow("mlbom_ok", "Every component is signed, pinned, verified, aged 30+ days and not VEX-affected.", "LOW") if {
	count(mlbom_problems) == 0
} else := allow("mlbom_override", "Supply-chain findings overridden by a hardware-key signature.", "MEDIUM") if {
	mlbom_override
} else := deny("mlbom_rejected", sprintf("Rejected components: %v", [sort([sprintf("%s:%s", [x[0], x[1]]) | some x in mlbom_problems])]), "HIGH")

# ---------------------------------------------------------------- §8.2 envelope pinning

receipt_envelope_decision := deny("envelope_unverified", "DSSE attestation did not verify.", "HIGH") if {
	not flag(["envelope", "verified"])
} else := deny("envelope_alg", "Signature alg differs from the alg pinned for this key.", "CRITICAL") if {
	str(["envelope", "alg"]) != str(["envelope", "pinned_alg"])
} else := deny("envelope_alg", "Signature alg differs from the alg pinned for this key.", "CRITICAL") if {
	not str(["envelope", "alg"]) in {"ES256", "ES256+ML-DSA-65"}
} else := deny("envelope_epoch", "Signature predates the key's revocation epoch.", "CRITICAL") if {
	e := object.get(input, ["envelope", "revocation_epoch"], null)
	m := object.get(input, ["envelope", "min_revocation_epoch"], null)
	not e >= m
} else := deny("envelope_epoch", "Signature predates the key's revocation epoch.", "CRITICAL") if {
	not is_number(object.get(input, ["envelope", "revocation_epoch"], null))
} else := deny("envelope_epoch", "Signature predates the key's revocation epoch.", "CRITICAL") if {
	not is_number(object.get(input, ["envelope", "min_revocation_epoch"], null))
} else := deny("envelope_hardware_quote", "Tainted local inference needs a bound hardware quote.", "HIGH") if {
	flag(["envelope", "tainted_local_inference"])
	not flag(["envelope", "hardware_quote_bound"])
} else := allow("envelope_ok", "Attestation verified with its pinned alg and current epoch.", "LOW")
