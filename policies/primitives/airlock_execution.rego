# SPDX-License-Identifier: Apache-2.0
# AIRLOCK-WIRE-v2.3 execution-integrity policies (Apache-2.0). Same package and
# Decision shape as airlock_primitives.rego; fail-closed object.get reads and
# ordered else-chains that end in a final branch.
#
#   idempotency_decision        every tools/call carries a deterministic
#                               idempotency_key the PEP recomputed; a mutating
#                               call never executes twice.            (§9.1)
#   iteration_decision          bounded loops: iteration_count below the cap,
#                               checkpoint_epoch never regresses, and a new
#                               epoch (Continue-As-New) needs a verified
#                               checkpoint receipt.                    (§9.2)
#   retrieval_decision          external retrieval enters only as query-bounded
#                               plain-text highlights from pinned domains.  (§9.3)
#   citation_decision           every field of a structured tool output cites
#                               a retrieval the session admitted.      (§9.4)
#   transitive_impact_decision  a code edit whose transitive blast radius
#                               reaches a restricted compliance marking needs
#                               a hardware-key step-up (ITAR/USML also a
#                               U.S.-person attestation).              (§9.5)
#
# Rego verifies no digest or signature: the PEP (src/wire/execution.ts)
# recomputes keys, scans content and verifies receipts, and hands in booleans.
package airlock.primitives

import rego.v1

int_at(path) := v if {
	v := object.get(input, path, null)
	is_number(v)
	v >= 0
	v == floor(v)
} else := -1

# ---------------------------------------------------------------- §9.1 idempotency

idem_key_shape if regex.match(`^[0-9a-f]{64}$`, str(["idempotency", "key"]))

idem_mutating if object.get(input, ["idempotency", "mutating"], true) != false

idempotency_decision := deny("idempotency_key_missing", "tools/call needs a 64-hex idempotency_key.", "HIGH") if {
	not idem_key_shape
} else := deny("idempotency_key_mismatch", "idempotency_key is not SHA-256(session, step, tool, canonical args).", "HIGH") if {
	not flag(["idempotency", "recomputed_match"])
} else := deny("idempotency_duplicate_mutation", "This mutation already executed; return the original receipt instead.", "HIGH") if {
	flag(["idempotency", "seen"])
	idem_mutating
} else := allow("idempotency_replay_read", "Read-only replay of a recorded step.", "NONE") if {
	flag(["idempotency", "seen"])
} else := allow("idempotency_ok", "First execution of this step.", "LOW")

# ---------------------------------------------------------------- §9.2 iteration caps

default_max_iterations := 25

max_iterations := n if {
	n := object.get(input, ["limits", "max_iterations"], default_max_iterations)
	is_number(n)
	n >= 1
	n <= 1000
	n == floor(n)
} else := 0

iteration_count := int_at(["loop", "iteration_count"])

checkpoint_epoch := int_at(["loop", "checkpoint_epoch"])

session_epoch := int_at(["session", "checkpoint_epoch"])

iteration_decision := deny("iteration_fields_invalid", "iteration_count and checkpoint_epoch must be non-negative integers.", "HIGH") if {
	iteration_count < 0
} else := deny("iteration_fields_invalid", "iteration_count and checkpoint_epoch must be non-negative integers.", "HIGH") if {
	checkpoint_epoch < 0
} else := deny("iteration_cap_invalid", "limits.max_iterations must be an integer in 1..1000.", "HIGH") if {
	max_iterations == 0
} else := deny("checkpoint_epoch_regressed", "checkpoint_epoch is older than the session's; stale branch of the run.", "HIGH") if {
	session_epoch >= 0
	checkpoint_epoch < session_epoch
} else := deny("checkpoint_unverified", "A new checkpoint_epoch (Continue-As-New) needs a verified checkpoint receipt.", "HIGH") if {
	checkpoint_epoch > max([session_epoch, 0])
	not flag(["checkpoint", "verified"])
} else := deny("checkpoint_carried_iterations", "Continue-As-New resets iteration_count to 0.", "MEDIUM") if {
	checkpoint_epoch > max([session_epoch, 0])
	iteration_count != 0
} else := deny("continue_as_new_required", "Loop reached its iteration cap; checkpoint and Continue-As-New.", "MEDIUM") if {
	iteration_count >= max_iterations
} else := allow("iteration_ok", "Within the loop's iteration cap.", "NONE")

# ---------------------------------------------------------------- §9.3 bounded retrieval

retrieval_content_types := {"text/plain", "text/markdown"}

default_max_highlights := 8

default_max_chars := 4000

retrieval_domain := lower(str(["retrieval", "domain"]))

allowed_domains := d if {
	d := object.get(input, "allowed_domains", [])
	is_array(d)
} else := []

domain_pinned if {
	some a in allowed_domains
	is_string(a)
	a != ""
	retrieval_domain == lower(a)
}

domain_pinned if {
	some a in allowed_domains
	is_string(a)
	a != ""
	endswith(retrieval_domain, concat("", [".", lower(a)]))
}

highlight_count := int_at(["retrieval", "highlight_count"])

total_chars := int_at(["retrieval", "total_chars"])

cap_or_default(path, d) := n if {
	n := object.get(input, path, d)
	is_number(n)
	n >= 1
} else := d

retrieval_decision := deny("retrieval_domain_not_pinned", "Source domain is not on the pinned allowlist.", "HIGH") if {
	not domain_pinned
} else := deny("retrieval_raw_markup", "Raw HTML/JS reached the envelope; only stripped plain text is admitted.", "HIGH") if {
	object.get(input, ["retrieval", "markup_detected"], true) != false
} else := deny("retrieval_content_type", "Only text/plain or text/markdown highlights are admitted.", "HIGH") if {
	not str(["retrieval", "content_type"]) in retrieval_content_types
} else := deny("retrieval_unbounded", "Highlights must be bound to the query (no full-page dumps).", "MEDIUM") if {
	not flag(["retrieval", "query_bound"])
} else := deny("retrieval_counts_invalid", "highlight_count and total_chars must be non-negative integers.", "HIGH") if {
	highlight_count < 1
} else := deny("retrieval_counts_invalid", "highlight_count and total_chars must be non-negative integers.", "HIGH") if {
	total_chars < 0
} else := deny("retrieval_over_budget", "Too many highlights or characters for the retrieval budget.", "MEDIUM") if {
	highlight_count > cap_or_default(["limits", "max_highlights"], default_max_highlights)
} else := deny("retrieval_over_budget", "Too many highlights or characters for the retrieval budget.", "MEDIUM") if {
	total_chars > cap_or_default(["limits", "max_chars"], default_max_chars)
} else := allow("retrieval_ok", "Query-bounded highlights from a pinned domain.", "LOW")

# ---------------------------------------------------------------- §9.4 field-level citations

list_at(path) := v if {
	v := object.get(input, path, null)
	is_array(v)
} else := ["__invalid__"]

citation_decision := deny("citation_fields_invalid", "uncited_fields and unknown_sources must be lists.", "HIGH") if {
	"__invalid__" in list_at(["citations", "uncited_fields"])
} else := deny("citation_fields_invalid", "uncited_fields and unknown_sources must be lists.", "HIGH") if {
	"__invalid__" in list_at(["citations", "unknown_sources"])
} else := deny("citation_empty_output", "A structured output with no fields cites nothing.", "MEDIUM") if {
	int_at(["citations", "field_count"]) < 1
} else := deny("citation_missing", "Every output field needs a provenance citation.", "MEDIUM") if {
	count(list_at(["citations", "uncited_fields"])) > 0
} else := deny("citation_unknown_source", "A citation points at a source this session never admitted.", "HIGH") if {
	count(list_at(["citations", "unknown_sources"])) > 0
} else := deny("citation_quote_mismatch", "A cited quote does not hash to the admitted highlight.", "HIGH") if {
	not flag(["citations", "quotes_verified"])
} else := allow("citation_ok", "Every field cites an admitted retrieval.", "LOW")

# ---------------------------------------------------------------- §9.5 transitive impact gate

restricted_impact := {"PCI", "HIPAA", "PHI", "CUI", "ITAR", "USML", "EAR"}

export_controlled := {"ITAR", "USML"}

impacted := m if {
	m := object.get(input, ["impact", "impacted_markings"], null)
	is_array(m)
	every x in m {
		is_string(x)
	}
} else := ["__invalid__"]

unknown_impact := {x | some x in impacted; x != "NONE"; not x in restricted_impact}

restricted_hits := {x | some x in impacted; x in restricted_impact}

hardware_step_up if {
	flag(["step_up", "verified"])
	str(["step_up", "authenticator_attachment"]) == "cross-platform"
	flag(["step_up", "user_verified"])
}

transitive_impact_decision := deny("impact_metadata_missing", "Code edits need precomputed blast-radius metadata; fail closed.", "HIGH") if {
	"__invalid__" in impacted
} else := deny("impact_marking_unknown", "Unknown compliance marking in the blast radius.", "HIGH") if {
	count(unknown_impact) > 0
} else := deny("impact_graph_stale", "Blast-radius graph predates the edited revision; recompute.", "HIGH") if {
	not flag(["impact", "graph_current"])
} else := deny("impact_export_controlled", "Edit reaches ITAR/USML paths; needs a U.S.-person attestation.", "CRITICAL") if {
	some x in restricted_hits
	x in export_controlled
	not flag(["actor", "us_person_attested"])
} else := challenge("transitive_impact_step_up", "Edit transitively reaches a restricted compliance path; hardware-key step-up required.", "HIGH") if {
	count(restricted_hits) > 0
	not hardware_step_up
} else := allow("transitive_impact_approved", "Restricted reach approved by a hardware-key step-up.", "MEDIUM") if {
	count(restricted_hits) > 0
} else := allow("transitive_impact_none", "No restricted compliance path in the blast radius.", "LOW")
