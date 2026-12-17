# SPDX-License-Identifier: Apache-2.0
package airlock.primitives_test

import rego.v1

import data.airlock.primitives

# ---------------------------------------------------------------- markings

local_ep := {"kind": "loopback", "host": "127.0.0.1"}

us_baa := {"kind": "remote", "region": "us", "approved": true, "attestations": {"baa": true}}

test_marking_local_always_ok if {
	every m in [["PHI"], ["ITAR"], ["CUI", "EAR", "PCI"], ["NONE"]] {
		d := primitives.marking_decision with input as {"markings": m, "endpoint": local_ep}
		d.allow
	}
}

test_marking_phi_us_baa_ok if primitives.marking_decision.allow with input as {"markings": ["PHI"], "endpoint": us_baa}

test_marking_downgrades_to_local if {
	every inp in [
		{"markings": ["PHI"], "endpoint": object.union(us_baa, {"region": "eu"})},
		{"markings": ["PHI"], "endpoint": object.union(us_baa, {"approved": false})},
		{"markings": ["PCI"], "endpoint": us_baa},
		{"markings": ["ITAR"], "endpoint": object.union(us_baa, {"attestations": {"never": true}})},
		{"markings": ["NONE"], "endpoint": {"kind": "remote"}},
	] {
		d := primitives.marking_decision with input as inp
		d.reason_code == "marking_downgrade_local"
	}
}

test_marking_wrong_types_deny if {
	every inp in [{}, {"markings": "PHI", "endpoint": local_ep}, {"markings": [1], "endpoint": local_ep}, {"markings": ["SECRET"], "endpoint": local_ep}, {"markings": ["PHI"]}] {
		d := primitives.marking_decision with input as inp
		d.status == "DENY"
	}
}

# ---------------------------------------------------------------- tools

schema := concat("", ["cd" | some _ in numbers.range(1, 32)])

tool_base := {
	"call": {"method": "tools/call", "tool": "mail.draft", "verb": "draft", "args_schema_sha256": schema, "args_valid": true, "recipients": ["ops@example.test"], "targets": []},
	"pins": {"mail.draft": {"tier": "A2", "args_schema_sha256": schema, "recipients": ["ops@example.test"]}},
	"session": {"max_tier": "A3"},
}

with_call(extra) := object.union(tool_base, {"call": object.union(tool_base.call, extra)})

test_tool_admitted if primitives.tool_decision.allow with input as tool_base

test_tool_default_deny if {
	d := primitives.tool_decision with input as with_call({"tool": "shell.exec"})
	d.reason_code == "tool_not_pinned"
}

test_tool_schema_recipients_method if {
	r1 := primitives.tool_decision with input as with_call({"args_schema_sha256": "00"})
	r1.reason_code == "tool_schema_mismatch"
	r2 := primitives.tool_decision with input as with_call({"args_valid": "yes"})
	r2.reason_code == "tool_args_invalid"
	r3 := primitives.tool_decision with input as with_call({"recipients": ["attacker@evil.test"]})
	r3.reason_code == "tool_recipient_not_allowed"
	r4 := primitives.tool_decision with input as with_call({"method": "resources/read"})
	r4.reason_code == "tool_method_not_tools_call"
}

test_tool_d4_self_modification_blocked if {
	every t in ["policies/airlock.rego", ".mcp.json", "home/.claude/settings.json", "skills/deploy/SKILL.md", ".semgrep/airlock.yml", "claude_desktop_config.json"] {
		d := primitives.tool_decision with input as with_call({"targets": [t]})
		d.reason_code == "tool_self_modification"
	}
}

test_tool_autonomy_tiers if {
	r5 := primitives.tool_decision with input as object.union(tool_base, {"session": {"max_tier": "A1"}})
	r5.reason_code == "tool_autonomy_exceeded"
	r6 := primitives.tool_decision with input as object.remove(tool_base, ["session"])
	r6.reason_code == "tool_autonomy_exceeded"
	a5 := object.union(tool_base, {"pins": {"mail.draft": object.union(tool_base.pins["mail.draft"], {"tier": "A5"})}, "session": {"max_tier": "A5"}})
	r7 := primitives.tool_decision with input as a5
	r7.reason_code == "tool_a5_forbidden"
}

test_tool_commit_needs_step_up if {
	every v in ["commit", "submit", "transfer", "publish", "PUBLISH"] {
		d := primitives.tool_decision with input as with_call({"verb": v})
		d.status == "CHALLENGE_REQUIRED"
	}
	primitives.tool_decision.allow with input as object.union(with_call({"verb": "submit"}), {"step_up": {"verified": true}})
	not primitives.tool_decision.allow with input as object.union(with_call({"verb": "submit"}), {"step_up": {"verified": "true"}})
}

# ---------------------------------------------------------------- SSRF + delegation

test_ssrf_blocks if {
	every h in ["169.254.169.254", "169.254.1.1", "metadata.google.internal", "printer.local", "db.internal", "localhost", "0.0.0.0", ""] {
		d := primitives.ssrf_decision with input as {"target": {"host": h, "port": 80, "resolved_public": true}, "allowed_loopback_ports": [8080]}
		not d.allow
	}
}

test_ssrf_loopback_ports if {
	primitives.ssrf_decision.allow with input as {"target": {"host": "127.0.0.1", "port": 8080}, "allowed_loopback_ports": [8080]}
	not primitives.ssrf_decision.allow with input as {"target": {"host": "127.0.0.1", "port": 6379}, "allowed_loopback_ports": [8080]}
	not primitives.ssrf_decision.allow with input as {"target": {"host": "127.0.0.1", "port": "8080"}, "allowed_loopback_ports": [8080]}
}

test_ssrf_public_needs_resolution_check if {
	primitives.ssrf_decision.allow with input as {"target": {"host": "api.example.com", "resolved_public": true}}
	not primitives.ssrf_decision.allow with input as {"target": {"host": "api.example.com"}}
}

dlg_ok := {"verified": true, "first_use": true, "bound_to_call": true, "static_credential": false}

test_delegation if {
	primitives.delegation_decision.allow with input as {"delegation": dlg_ok}
	every k in ["verified", "first_use", "bound_to_call"] {
		not primitives.delegation_decision.allow with input as {"delegation": object.union(dlg_ok, {k: false})}
	}
	not primitives.delegation_decision.allow with input as {"delegation": object.union(dlg_ok, {"static_credential": true})}
	not primitives.delegation_decision.allow with input as {}
}

# ---------------------------------------------------------------- preflight

test_preflight if {
	primitives.preflight_decision.allow with input as {"preflight": {"verdict": "ALLOW", "confidence": 0.95, "threshold": 0.9}}
	r8 := primitives.preflight_decision with input as {"preflight": {"verdict": "ALLOW", "confidence": 0.5, "threshold": 0.9}}
	r8.reason_code == "preflight_low_confidence"
	r9 := primitives.preflight_decision with input as {"preflight": {"verdict": "ESCALATE", "confidence": 1, "threshold": 0.9}}
	r9.status == "CHALLENGE_REQUIRED"
	r10 := primitives.preflight_decision with input as {"preflight": {"verdict": "QUARANTINE", "confidence": 1, "threshold": 0.9}}
	r10.blast_radius == "CRITICAL"
}

test_preflight_wrong_types_never_allow if {
	every p in [{}, {"verdict": "allow"}, {"verdict": "ALLOW", "confidence": "1", "threshold": 0.9}, {"verdict": "ALLOW", "confidence": 1, "threshold": 0.1}, {"verdict": "ALLOW", "confidence": 2, "threshold": 0.9}] {
		not primitives.preflight_decision.allow with input as {"preflight": p}
	}
}

# ---------------------------------------------------------------- ML-BOM

pin := concat("", ["ef" | some _ in numbers.range(1, 32)])

good_model := {"kind": "model", "purl": "pkg:huggingface/acme/model@abc", "sha256": pin, "digest_verified": true, "signed": true, "age_days": 90, "vex_state": "not_affected"}

bom(cs) := {"mlbom": {"bomFormat": "CycloneDX", "components": cs}}

test_mlbom_ok if primitives.mlbom_decision.allow with input as bom([good_model])

test_mlbom_rejects if {
	every bad in [
		object.union(good_model, {"signed": false}),
		object.union(good_model, {"sha256": null}),
		object.union(good_model, {"digest_verified": false}),
		object.union(good_model, {"age_days": 3}),
		object.union(good_model, {"age_days": "100"}),
		object.union(good_model, {"vex_state": "exploitable"}),
		object.union(good_model, {"vex_state": null}),
		object.union(good_model, {"purl": "pkg:npm/x@1"}),
	] {
		d := primitives.mlbom_decision with input as bom([good_model, bad])
		d.reason_code == "mlbom_rejected"
	}
}

test_mlbom_override_and_format if {
	young := bom([object.union(good_model, {"age_days": 2})])
	r11 := primitives.mlbom_decision with input as object.union(young, {"override": {"hardware_key_verified": true, "covers_bom": true}})
	r11.reason_code == "mlbom_override"
	not primitives.mlbom_decision.allow with input as object.union(young, {"override": {"hardware_key_verified": true}})
	not primitives.mlbom_decision.allow with input as {"mlbom": {"bomFormat": "SPDX", "components": [good_model]}}
	not primitives.mlbom_decision.allow with input as {}
}

# ---------------------------------------------------------------- envelope

env_ok := {"verified": true, "alg": "ES256", "pinned_alg": "ES256", "revocation_epoch": 3, "min_revocation_epoch": 2}

test_envelope_ok if primitives.receipt_envelope_decision.allow with input as {"envelope": env_ok}

test_envelope_rejects if {
	every e in [
		object.union(env_ok, {"verified": false}),
		object.union(env_ok, {"alg": "ES256+ML-DSA-65"}),
		object.union(env_ok, {"alg": "RS256", "pinned_alg": "RS256"}),
		object.union(env_ok, {"revocation_epoch": 1}),
		object.union(env_ok, {"revocation_epoch": "9"}),
		object.union(env_ok, {"tainted_local_inference": true}),
	] {
		not primitives.receipt_envelope_decision.allow with input as {"envelope": e}
	}
	primitives.receipt_envelope_decision.allow with input as {"envelope": object.union(env_ok, {"tainted_local_inference": true, "hardware_quote_bound": true})}
}
