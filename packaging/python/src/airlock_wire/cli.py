# SPDX-License-Identifier: Apache-2.0
"""`airlock-verify`: check one compact receipt against a proxy receipt log and a public key."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import verify_compact_receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="airlock-verify", description="Verify an AirLock receipt offline.")
    parser.add_argument("compact", type=Path, help="CompactReceipt JSON file")
    parser.add_argument("--receipts", type=Path, required=True, help="receipt log written by the proxy (NDJSON)")
    parser.add_argument("--key", type=Path, required=True, help="signer's public key (JWK)")
    args = parser.parse_args(argv)
    try:
        compact = json.loads(args.compact.read_text("utf-8"))
        key = json.loads(args.key.read_text("utf-8"))
        rows = [json.loads(line) for line in args.receipts.read_text("utf-8").splitlines() if line.strip()]
        receipt = next((row["receipt"] for row in rows if row["rid"] == compact["rid"]), None)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"cannot read input: {error}", file=sys.stderr)
        return 2
    if receipt is None:
        print("FAILED: no receipt with this rid in the log")
        return 1
    result = verify_compact_receipt(compact, receipt, key)
    print(f"{'OK' if result.ok else 'FAILED'}: {result.reason}")
    return 0 if result.ok else 1
