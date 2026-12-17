# SPDX-License-Identifier: Apache-2.0
"""Offline verification of AIRLOCK-WIRE-v1 receipts and challenges.

Mirrors `verifyCompactReceipt` and `wwwAuthenticate` in the TypeScript reference implementation.
Anything malformed is a failed verification, never an exception.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from collections.abc import Mapping
from typing import Any, NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

__all__ = ["AIRLOCK_RPC_ERROR", "Challenge", "Verification", "canonical_json", "jwk_thumbprint", "parse_www_authenticate", "verify_compact_receipt"]

#: JSON-RPC error code for any decision other than ALLOW.
AIRLOCK_RPC_ERROR = -32001

_DEC = {"ALLOW": "A", "DENY": "D", "CHALLENGE_REQUIRED": "C"}
_BR = {"NONE": "N", "LOW": "L", "MEDIUM": "M", "HIGH": "H", "CRITICAL": "C"}
_MAX_SAFE = 2**53 - 1
_INDEX = re.compile(r"(?:0|[1-9][0-9]{0,9})\Z")


class Verification(NamedTuple):
    ok: bool
    reason: str


class Challenge(NamedTuple):
    realm: str
    schemes: tuple[str, ...]
    nonce: str
    error: str


def _member_order(key: str) -> tuple[int, int, bytes]:
    # JavaScript lists array-index keys first, in number order, then the rest by UTF-16 code unit.
    if _INDEX.match(key) and int(key) < 2**32 - 1:
        return (0, int(key), b"")
    return (1, 0, key.encode("utf-16-be", "surrogatepass"))


def _normal(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("number is not finite")
        if value == int(value):
            if abs(value) > _MAX_SAFE:
                raise ValueError("integer is outside the interoperable range")
            return int(value)
        if abs(value) < 1e-4:
            raise ValueError("number has no interoperable text form")
        return value
    if isinstance(value, (list, tuple)):
        return [_normal(v) for v in value]
    if isinstance(value, Mapping) and all(isinstance(k, str) for k in value):
        return {k: _normal(value[k]) for k in sorted(value, key=_member_order)}
    raise ValueError(f"not a JSON value: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Byte-for-byte what the reference implementation signs; ValueError if it cannot be matched exactly."""
    return json.dumps(_normal(value), ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _b64url(text: Any, size: int) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if len(raw) != size:
        raise ValueError("wrong length")
    return raw


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 thumbprint of an EC key: the wire `kid`."""
    members = {name: jwk[name] for name in ("crv", "kty", "x", "y")}
    digest = hashlib.sha256(json.dumps(members, separators=(",", ":")).encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def verify_compact_receipt(compact: Any, receipt: Any, public_jwk: Any) -> Verification:
    """Checks a CompactReceipt against its full receipt and the signer's public P-256 JWK."""
    if not all(isinstance(part, Mapping) for part in (compact, receipt, public_jwk)):
        return Verification(False, "receipt, compact receipt and key must be JSON objects")
    try:
        signed = canonical_json(receipt).encode("utf-8")
        decision = receipt["decision"]
        expected = {
            "v": 1,
            "act": receipt["action"],
            "dec": _DEC[decision["status"]],
            "br": _BR[decision["blast_radius"]],
            "tl": decision.get("output_taint_lineage") or [],
            "ts": receipt["issued_at"],
            "us": receipt["latency_us"],
        }
        shown = canonical_json({name: compact[name] for name in expected})
        wanted = canonical_json(expected)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return Verification(False, "receipt is malformed")
    if hashlib.sha256(signed).hexdigest() != compact.get("rid"):
        return Verification(False, "rid does not match the full receipt")
    if shown != wanted:
        return Verification(False, "compact fields disagree with the signed receipt")
    try:
        if public_jwk["kty"] != "EC" or public_jwk["crv"] != "P-256":
            return Verification(False, "key is not a P-256 public key")
        x, y = (int.from_bytes(_b64url(public_jwk[name], 32), "big") for name in ("x", "y"))
        if jwk_thumbprint(public_jwk) != compact.get("kid"):
            return Verification(False, "kid does not name this key")
        raw = _b64url(compact.get("sig"), 64)
        signature = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key().verify(signature, signed, ec.ECDSA(hashes.SHA256()))
    except (KeyError, TypeError, ValueError, binascii.Error, InvalidSignature):
        return Verification(False, "signature does not verify")
    return Verification(True, "verified")


def parse_www_authenticate(header: str) -> Challenge | None:
    """Reads an `Airlock` step-up challenge, or None if the header is not a complete one."""
    scheme, _, rest = header.strip().partition(" ")
    if scheme.lower() != "airlock":
        return None
    fields = dict(re.findall(r'([a-z]+)="([^"\\]*)"', rest))
    if not fields.get("nonce") or not fields.get("scheme"):
        return None
    return Challenge(fields.get("realm", ""), tuple(fields["scheme"].split(",")), fields["nonce"], fields.get("error", ""))
