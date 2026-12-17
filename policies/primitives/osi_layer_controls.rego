# SPDX-License-Identifier: Apache-2.0
# OSI layer view over AIRLOCK-WIRE controls. Entrypoint airlock/osi/decision.
# TS mirror: decideOsiLayer in src/wire/osi.ts (Wasm-pinned in src/wire/osi.test.ts).
#
# Every decision carries the layer it was made at, so telemetry can group by
# layer without reading payloads. The layer rules compose the protocol's own
# decisions; they do not restate them.
#
#   L3/L4  ssrf_decision (metadata IPs, link-local, .local/.internal, loopback
#          allowlist) plus the client-side proxy rule: agent traffic may pass a
#          proxy only on 127.0.0.1, and never one that terminates TLS (a cloud
#          MITM inspection proxy breaks end-to-end encryption and receipt binding).
#   L6     the envelope is canonical JSON in DSSE (in-toto payload type), the
#          signature suite is ES256 or ES256+ML-DSA-65 and comes from the key
#          pin, never from the envelope, and taint provenance labels are present.
#   L7     the application-layer gate decided (Reef / Jetway / Visa / grants)
#          and its receipt was sealed before dispatch.
package airlock.osi

import rego.v1

import data.airlock.primitives

layer := v if {
	v := object.get(input, "layer", "")
	is_string(v)
} else := ""

tag := {"l3_l4": "L3/L4", "l6": "L6", "l7": "L7"}

flag(path) if object.get(input, path, false) == true

str(path) := v if {
	v := object.get(input, path, "")
	is_string(v)
} else := ""

out(allow, code) := {"layer": object.get(tag, layer, "unknown"), "allow": allow, "status": status(allow), "reason_code": code}

status(true) := "ALLOW"

status(false) := "DENY"

proxy := object.get(input, ["transport", "proxy"], null)

mitm_kinds := {"cloud_swg", "tls_inspection", "casb_inline", "cloud_mitm"}

suites := {"ES256", "ES256+ML-DSA-65"}

intoto := "application/vnd.in-toto+json"

decision := out(false, "osi_unknown_layer") if {
	not layer in object.keys(tag)
} else := out(false, "osi_l4_cloud_mitm_proxy") if {
	layer == "l3_l4"
	proxy != null
	mitm_proxy
} else := out(false, "osi_l4_remote_proxy") if {
	layer == "l3_l4"
	proxy != null
	str(["transport", "proxy", "host"]) != "127.0.0.1"
} else := out(primitives.ssrf_decision.allow, primitives.ssrf_decision.reason_code) if {
	layer == "l3_l4"
} else := out(false, "osi_l6_not_canonical") if {
	layer == "l6"
	not flag(["envelope", "canonical"])
} else := out(false, "osi_l6_not_dsse") if {
	layer == "l6"
	str(["envelope", "payload_type"]) != intoto
} else := out(false, "osi_l6_suite") if {
	layer == "l6"
	not str(["envelope", "alg"]) in suites
} else := out(false, "osi_l6_alg_from_envelope") if {
	layer == "l6"
	str(["envelope", "alg_source"]) != "key_pin"
} else := out(false, "osi_l6_no_provenance") if {
	layer == "l6"
	not is_array(object.get(input, ["envelope", "taint"], null))
} else := out(true, "osi_l6_ok") if {
	layer == "l6"
} else := out(false, "osi_l7_receipt_after_dispatch") if {
	layer == "l7"
	not flag(["l7", "receipt_sealed_before_dispatch"])
} else := out(false, "osi_l7_no_gate_decision") if {
	l7_code == "osi_l7_no_gate_decision"
} else := out(object.get(input, ["l7", "gate", "allow"], false) == true, l7_code)

mitm_proxy if flag(["transport", "proxy", "terminates_tls"])

mitm_proxy if str(["transport", "proxy", "kind"]) in mitm_kinds

l7_code := c if {
	c := object.get(input, ["l7", "gate", "reason_code"], "")
	is_string(c)
	c != ""
} else := "osi_l7_no_gate_decision"
