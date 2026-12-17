# SPDX-License-Identifier: Apache-2.0
import base64
import copy
import hashlib
import unittest

from airlock_wire import canonical_json, jwk_thumbprint, parse_www_authenticate, verify_compact_receipt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def signed():
    private = ec.generate_private_key(ec.SECP256R1())
    point = private.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64url(point.x.to_bytes(32, "big")), "y": b64url(point.y.to_bytes(32, "big"))}
    receipt = {
        "version": 1, "scenario_id": "t", "action": "mcp.x", "taint_lineage": ["PHI"], "attestation_scheme": None,
        "decision": {"allow": False, "status": "DENY", "reason": "caf\u00e9 \U0001f512", "blast_radius": "HIGH", "output_taint_lineage": ["PHI"]},
        "latency_us": 12, "issued_at": "2026-12-17T00:00:00.000Z",
    }
    text = canonical_json(receipt).encode()
    r, s = decode_dss_signature(private.sign(text, ec.ECDSA(hashes.SHA256())))
    compact = {
        "v": 1, "rid": hashlib.sha256(text).hexdigest(), "act": "mcp.x", "dec": "D", "br": "H", "tl": ["PHI"],
        "sig": b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big")), "kid": jwk_thumbprint(jwk), "ts": receipt["issued_at"], "us": 12,
    }
    return compact, receipt, jwk


class Receipts(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(verify_compact_receipt(*signed()), (True, "verified"))

    def test_every_change_is_refused(self):
        compact, receipt, jwk = signed()
        for name, value in {"v": True, "rid": "0" * 64, "act": "y", "dec": "A", "br": "N", "tl": [], "sig": compact["sig"][:-2], "kid": "k", "ts": "z", "us": 13}.items():
            with self.subTest(name):
                self.assertFalse(verify_compact_receipt({**compact, name: value}, receipt, jwk).ok)
                self.assertFalse(verify_compact_receipt({k: v for k, v in compact.items() if k != name}, receipt, jwk).ok)
        changed = copy.deepcopy(receipt)
        changed["decision"]["status"] = "ALLOW"
        self.assertFalse(verify_compact_receipt(compact, changed, jwk).ok)
        self.assertFalse(verify_compact_receipt(compact, receipt, signed()[2]).ok)

    def test_malformed_input_never_raises(self):
        compact, receipt, jwk = signed()
        for bad in (None, 1, "x", [], {}, {"decision": None}, {"decision": []}, {**receipt, "decision": {"status": []}}, {**receipt, "latency_us": float("nan")}, {**receipt, "action": "\ud800"}):
            self.assertFalse(verify_compact_receipt(compact, bad, jwk).ok)
            self.assertFalse(verify_compact_receipt(bad, receipt, jwk).ok)
            self.assertFalse(verify_compact_receipt(compact, receipt, bad).ok)
        self.assertFalse(verify_compact_receipt(compact, receipt, {**jwk, "crv": "P-384"}).ok)
        self.assertFalse(verify_compact_receipt(compact, receipt, {**jwk, "x": jwk["y"]}).ok)


class Text(unittest.TestCase):
    def test_canonical_json_matches_javascript(self):
        # Expected text is what JSON.stringify gives for the same value with sorted keys.
        value = {"b": 1.0, "a": [True, None, -0.0, 0.5], "10": 1, "9": 2, "\uffff": 3, "\U0001f512": 4, "t": "\x7f\n\"/"}
        self.assertEqual(canonical_json(value), '{"9":2,"10":1,"a":[true,null,0,0.5],"b":1,"t":"\x7f\\n\\"/","\U0001f512":4,"\uffff":3}')
        for bad in (float("inf"), 2**53, 1e-7, {1: 2}, b"x"):
            with self.assertRaises(ValueError):
                canonical_json(bad)

    def test_challenge_header(self):
        header = 'Airlock realm="r", scheme="SD-JWT+DPoP,Noir/UltraHonk", nonce="n", error="step_up_required"'
        self.assertEqual(parse_www_authenticate(header), ("r", ("SD-JWT+DPoP", "Noir/UltraHonk"), "n", "step_up_required"))
        for bad in ("", "Bearer x", 'Airlock realm="r"', 'Basic nonce="n", scheme="s"'):
            self.assertIsNone(parse_www_authenticate(bad))


if __name__ == "__main__":
    unittest.main()
