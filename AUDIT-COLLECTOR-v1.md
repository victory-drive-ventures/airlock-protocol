# AirLock audit collector, version 1

How `airlock audit` copies a sealed ledger to a collector, and what a collector must do for that copy to be worth something. The client is
in [`packages/cli/src/audit.ts`](packages/cli/src/audit.ts). This repository contains no collector, only a stand-in for tests
([`audit.test.ts`](packages/cli/tests/audit.test.ts)).

## What it proves

| Question | Answered by |
|---|---|
| Was a receipt changed or removed after the collector had it? | The collector's own copy, and its signature over the count and hashes |
| Who vouches for that? | Whoever holds the collector's key. It is never on the computer that made the receipts |
| Which computer sent it? | The device key, if one is used. On a security key or in a TPM it cannot be copied off |

It does **not** prove that a receipt is true, or that every call has one. Someone who controls the computer can still hold receipts back,
or invent them, before they are sent. A collector should therefore watch for computers that
go quiet or start a new record, for sessions that lose the mark of outside content, and list approvals for the person they name.

## Request

`POST <collector>/v1/batches`, over HTTPS, with `Authorization: Bearer <token>` and this JSON body:

| Field | What it is |
|---|---|
| `batch` | The batch below, as canonical JSON text (sorted keys, no spaces) |
| `device` | Optional. An SSH signature over the exact bytes of `batch`, namespace `airlock-audit` |

| Field of `batch` | What it is |
|---|---|
| `v`, `type` | `1`, `airlock-audit-batch` |
| `ledger` | 32 hex digits: a random name for this record |
| `from`, `prev` | How many receipts the collector should have, and the point it should be at |
| `to` | The point after this batch |
| `lines` | The exact ledger lines, at most 500 |
| `seals`, `keys` | The exact seal lines that end in this batch, and the public key of each, as a JWK |
| `sent_at` | The sender's clock |

A *point* is `{ "count", "head", "log" }`. `head` is the `entry_hash` of the last line. `log` is SHA-256 over the previous `log` (as hex text)
followed by the line. Both start as 64 zeros. A seal signs the same two values.

## What the collector must do

1. Check the token, and that it may write to this `ledger`. Check `device` against the keys it expects, if it requires one.
2. If `from` and `prev` are not the point it is at, change nothing and answer `409` with its own point.
3. For each line, check `seq`, `prev_hash` and `entry_hash`, where `entry_hash` is SHA-256 over `prev_hash` followed by the canonical receipt.
   Compute `log`. Check that the last point equals `to`.
4. For each seal, check that its key has the thumbprint `kid` (RFC 7638), that its signature holds, and that its `count`, `head` and `log` match.
   Check that its `prev` is the hash of the seal before it.
5. Store the lines, seals, keys and `device` where nobody can change or delete them, and only then answer. Never replace a line.

Anything else that is wrong gets another 4xx status, and is worth an alert.

## Answer

`200` or `409`, with `{ "ack": "<text>", "sig": "<base64url>" }`. `sig` is ES256 over the exact text of `ack`, with the collector's key. `ack` is JSON:

| Field | What it is |
|---|---|
| `v`, `type` | `1`, `airlock-audit-ack` |
| `ledger` | The same name |
| `count`, `head`, `log` | The point the collector is at now |
| `batch_sha256` | SHA-256 of the `batch` text |
| `received_at` | The collector's clock |
| `kid` | The thumbprint of its key |

Keep the key in an HSM or a cloud key service. The client pins its public half when a person connects it, and accepts no other.

## What the client does

- It sends after each seal. A collector that is away never stops a seal or a tool call; the next seal catches up.
- It keeps every answer in `audit-acks.ndjson`, and `airlock audit status` checks them against the ledger, without a network.
- When its ledger no longer contains what the collector signed for, it sends nothing more until a person connects again. That starts a
  new record. The old one stays at the collector.
