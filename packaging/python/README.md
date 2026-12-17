# airlock-wire

Checks AirLock Protocol receipts offline in Python. It verifies; it does not evaluate policy or sign anything.

Patent pending. Licensed under Apache-2.0. Not affiliated with the unrelated `airlock-protocol` project on PyPI.

```sh
airlock-verify compact.json --receipts ~/.airlock/airlock-receipts.ndjson --key ~/.airlock/.well-known/airlock/keys/<kid>.jwk
```

`compact.json` is the `CompactReceipt` that came back with the decision (`error.data.receipt`, or
`result._meta.airlock.receipt`). The command exits 0 only if the full receipt hashes to its `rid`, every compact
field matches, the key is the one `kid` names, and the ECDSA P-256 signature is valid.

```python
from airlock_wire import parse_www_authenticate, verify_compact_receipt

result = verify_compact_receipt(compact, receipt, public_jwk)   # result.ok, result.reason
challenge = parse_www_authenticate(response.headers["WWW-Authenticate"])  # realm, schemes, nonce, error
```

A valid signature shows that this key signed this decision. You still have to decide whether you trust the key.
