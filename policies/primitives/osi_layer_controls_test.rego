# SPDX-License-Identifier: Apache-2.0
package airlock.osi_test

import rego.v1

import data.airlock.osi

d(i) := r if {
	r := osi.decision with input as i
}

pub := {"host": "api.example", "resolved_public": true}

env := {"canonical": true, "payload_type": "application/vnd.in-toto+json", "alg": "ES256", "alg_source": "key_pin", "taint": ["UNTRUSTED_EXTERNAL"]}

test_l4_metadata_ip if {
	r := d({"layer": "l3_l4", "target": {"host": "169.254.169.254"}})
	r.reason_code == "ssrf_metadata"
	r.layer == "L3/L4"
}

test_l4_internal_suffix if d({"layer": "l3_l4", "target": {"host": "db.corp.internal"}}).reason_code == "ssrf_private_suffix"

test_l4_local_suffix if d({"layer": "l3_l4", "target": {"host": "printer.local"}}).reason_code == "ssrf_private_suffix"

test_l4_public_ok if d({"layer": "l3_l4", "target": pub}).allow

test_l4_loopback_port_allowed if d({"layer": "l3_l4", "target": {"host": "127.0.0.1", "port": 47100}, "allowed_loopback_ports": [47100]}).allow

test_l4_cloud_mitm_proxy if d({"layer": "l3_l4", "target": pub, "transport": {"proxy": {"host": "127.0.0.1", "kind": "cloud_swg"}}}).reason_code == "osi_l4_cloud_mitm_proxy"

test_l4_tls_terminating_loopback_proxy if d({"layer": "l3_l4", "target": pub, "transport": {"proxy": {"host": "127.0.0.1", "terminates_tls": true}}}).reason_code == "osi_l4_cloud_mitm_proxy"

test_l4_remote_proxy if d({"layer": "l3_l4", "target": pub, "transport": {"proxy": {"host": "proxy.vendor.example", "kind": "forward"}}}).reason_code == "osi_l4_remote_proxy"

test_l4_loopback_proxy_ok if d({"layer": "l3_l4", "target": pub, "transport": {"proxy": {"host": "127.0.0.1", "kind": "forward"}}}).allow

test_l6_ok if {
	r := d({"layer": "l6", "envelope": env})
	r.allow
	r.layer == "L6"
}

test_l6_hybrid_ok if d({"layer": "l6", "envelope": object.union(env, {"alg": "ES256+ML-DSA-65"})}).allow

test_l6_not_canonical if d({"layer": "l6", "envelope": object.union(env, {"canonical": "yes"})}).reason_code == "osi_l6_not_canonical"

test_l6_not_dsse if d({"layer": "l6", "envelope": object.union(env, {"payload_type": "application/json"})}).reason_code == "osi_l6_not_dsse"

test_l6_suite if d({"layer": "l6", "envelope": object.union(env, {"alg": "RS256"})}).reason_code == "osi_l6_suite"

test_l6_alg_from_envelope if d({"layer": "l6", "envelope": object.union(env, {"alg_source": "envelope"})}).reason_code == "osi_l6_alg_from_envelope"

test_l6_no_taint if d({"layer": "l6", "envelope": object.remove(env, ["taint"])}).reason_code == "osi_l6_no_provenance"

test_l7_gate_allow if {
	r := d({"layer": "l7", "l7": {"receipt_sealed_before_dispatch": true, "gate": {"allow": true, "reason_code": "trusted_mutation"}}})
	r.allow
	r.reason_code == "trusted_mutation"
	r.layer == "L7"
}

test_l7_gate_deny_passes_through if d({"layer": "l7", "l7": {"receipt_sealed_before_dispatch": true, "gate": {"allow": false, "reason_code": "untrusted_lineage_blocks_mutation"}}}).reason_code == "untrusted_lineage_blocks_mutation"

test_l7_receipt_late if d({"layer": "l7", "l7": {"gate": {"allow": true, "reason_code": "ok"}}}).reason_code == "osi_l7_receipt_after_dispatch"

test_l7_no_gate if d({"layer": "l7", "l7": {"receipt_sealed_before_dispatch": true, "gate": {"allow": true}}}).reason_code == "osi_l7_no_gate_decision"

test_l7_allow_not_bool if not d({"layer": "l7", "l7": {"receipt_sealed_before_dispatch": true, "gate": {"allow": "true", "reason_code": "x"}}}).allow

test_unknown_layer if d({"layer": "l2"}).reason_code == "osi_unknown_layer"

test_layer_not_string if d({"layer": ["l6"]}).reason_code == "osi_unknown_layer"

test_empty if d({}).status == "DENY"

test_l4_proxy_host_not_string if d({"layer": "l3_l4", "target": pub, "transport": {"proxy": {"host": 2130706433}}}).reason_code == "osi_l4_remote_proxy"
