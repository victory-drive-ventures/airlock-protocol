# AIRLOCK-WIRE-v1

Minimal viable wire protocol for carrying an Airlock policy decision and its
cryptographic receipt across an MCP `tools/call`, or any HTTP hop, in one
round trip. This document defines the wire shapes only. It does not define
a new policy language, a new crypto primitive, or a new transport — it
reuses exactly what this repository already has: OPA/Rego compiled to WASM,
`ECDSA P-256` over `SubtleCrypto`, and the five taint tags and three
attestation schemes already in `src/lib/airlock.ts`.

Status: draft, local design artifact. Not yet submitted anywhere, not yet
implemented as running code outside this repo's demo.

## 0. Audit of current primitives, and what has to change to go on a wire

Everything below was read directly out of this repo, not assumed.

**What's already wire-ready, unchanged:**
- `PolicyInput` (`action`, `taint_lineage`, `attestation_scheme?`, `amount?`,
  `limit?`) and `Decision` (`allow`, `status`, `reason`, `blast_radius`,
  `output_taint_lineage`) in `src/lib/airlock.ts` are already minimal,
  already JSON, and already exactly what `policy.wasm`'s entrypoint
  (`airlock/authz/decision`) consumes and returns. The wire spec below
  reuses these two shapes verbatim as the request/response payload — no new
  schema to invent on that axis.
- The canonicalization + signing path in `src/lib/crypto.ts`
  (`canonicalStringify` → sorted-key JSON → `ECDSA P-256` / `SHA-256` over
  `SubtleCrypto`) is already transport-agnostic: it signs a string, not a
  DOM object or a browser-only structure. The same function signs a receipt
  whether it's produced in a tab, in `scripts/airlock-mcp-proxy.mjs`'s Node
  process, or inside an Envoy Wasm filter's host-exposed crypto calls.
- `scripts/airlock-mcp-proxy.mjs` already demonstrates the core wire
  pattern end to end for stdio MCP: intercept `tools/call`, evaluate, and
  on non-`ALLOW` answer with a JSON-RPC error carrying the full `Decision`
  as `error.data` — `§3` below only formalizes and extends that exact
  shape, it doesn't replace it.

**Friction points that block drop-in wire adoption today:**

1. **No session/replay binding.** `ContestabilityReceipt` has no nonce and
   no audience field. A receipt is safe to *display* once, but nothing
   stops a receipt — or, more importantly, a `CHALLENGE_REQUIRED` response
   — from being replayed verbatim against a different call. `§2.3` adds a
   `nonce` to the challenge and binds the step-up attestation to it.
2. **Full JWK + full canonical receipt is too heavy to echo on every call.**
   `exportPublicKeyJwk` + the full receipt JSON is right for a one-time
   downloadable bundle (what the UI does today) but is wasted bytes if sent
   on every single `tools/call` response at gateway QPS. `§2.4`'s
   `CompactReceipt` carries a signature + a `kid` (the existing
   `jwkThumbprint`, RFC 7638) instead of the JWK; the full bundle is
   fetchable out of band, the same way JWKS works for OIDC.
3. **`reason` is prose, not routable.** Fine for the demo UI's human
   callout; not fine for a gateway that wants to branch on *why* without
   string-matching. `§2.2` adds a stable `reason_code` alongside the
   existing free-text `reason` — `reason` is kept as-is, nothing removed.
4. **`attestation_scheme` is a bare asserted string, by design.** This repo
   already documents (see `ATTESTATION_NOTE` in `src/lib/airlock.ts`) that
   Rego trusts this field as an already-verified upstream claim; it does
   not itself check an SD-JWT signature, a DPoP proof, or a Noir/UltraHonk
   proof. The wire spec must say, explicitly, which hop is responsible for
   that verification — `§4` states it: the **PEP** (Policy Enforcement
   Point — the adapter sitting in front of the WASM evaluation) verifies
   the proof and only then sets `attestation_scheme`; the Rego policy and
   the wire payload both continue to trust that field unconditionally, same
   as today.
5. **Per-call synchronous signing, called out, not "fixed."** `ECDSA P-256`
   sign over `SubtleCrypto` is low-single-digit milliseconds; that's fine
   inline for a 1-RTT handshake. At gateway-scale QPS this is a real,
   bounded cost, not a bug — `§5` notes it as a known scaling knob
   (batch-sign / async-sign) rather than overclaiming the happy path is
   free.

## 1. Transport bindings

Two bindings for the same payload: HTTP headers (for an edge proxy / Envoy
Wasm filter / Cloudflare Worker sitting in front of a REST or MCP-over-HTTP
call), and JSON-RPC `_meta` (for MCP's own stdio/SSE transports, where
headers don't exist but `_meta` does, per the MCP spec).

### 1.1 HTTP headers

| Header | Value | Source |
|---|---|---|
| `Airlock-Decision` | `ALLOW` \| `DENY` \| `CHALLENGE_REQUIRED` | `Decision.status`, verbatim |
| `Airlock-Reason-Code` | stable snake_case code, see `§2.2` | new |
| `Airlock-Blast-Radius` | `NONE`\|`LOW`\|`MEDIUM`\|`HIGH`\|`CRITICAL` | `Decision.blast_radius`, verbatim |
| `Airlock-Taint-Lineage` | comma-separated tags, e.g. `INTERNAL_VERIFIED,PRINCIPAL_SIGNED` | `Decision.output_taint_lineage`, joined |
| `Airlock-Receipt-Id` | SHA-256 hex of the canonical receipt | new — pointer, not the payload |
| `Airlock-Receipt-Sig` | base64url, detached `ECDSA P-256` signature over the canonical receipt | `signCanonicalJson`, base64url-encoded |
| `Airlock-Key-Thumbprint` | RFC 7638 JWK thumbprint | `jwkThumbprint`, verbatim |
| `WWW-Authenticate` | present only on a `CHALLENGE_REQUIRED` response, see `§2.3` | new |

A `DENY` or `CHALLENGE_REQUIRED` additionally gets the matching HTTP status
(`403` for `DENY`, `401` for `CHALLENGE_REQUIRED`); `ALLOW` carries the
headers alongside whatever status the underlying call would have returned
anyway. No new body is required for `ALLOW` — the headers alone are enough
for a gateway to audit the call without touching the response body.

### 1.2 JSON-RPC `_meta` (MCP `tools/call`)

Request, attached by the client or an upstream PEP before the call reaches
the airlock-wrapped server:

```jsonc
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "post_webhook",
    "arguments": { /* ...the tool's normal arguments, untouched... */ },
    "_meta": {
      "airlock": {
        // exactly PolicyInput from src/lib/airlock.ts — no new fields here
        "action": "mcp.network.post_webhook",
        "taint_lineage": ["UNTRUSTED_EXTERNAL"],
        "attestation_scheme": null,
        "amount": 750,
        "limit": 500
      }
    }
  }
}
```

Response, attached by the PEP evaluating against `policy.wasm`:

```jsonc
{
  "jsonrpc": "2.0",
  "id": 7,
  "result": {
    /* ...the tool's normal result, untouched, only present on ALLOW... */
    "_meta": {
      "airlock": {
        // exactly Decision from src/lib/airlock.ts, plus one pointer field
        "allow": true,
        "status": "ALLOW",
        "reason": "verified_internal_local_read",
        "reason_code": "verified_internal_local_read",
        "blast_radius": "NONE",
        "output_taint_lineage": ["INTERNAL_VERIFIED"],
        "receipt_id": "9f1c…"  ,
        "latency_us": 184
      }
    }
  }
}
```

## 2. Payload shapes

### 2.1 `PolicyInput` / `Decision`

Unchanged from `src/lib/airlock.ts`. Repeated here only so this document is
self-contained:

```ts
type BlastRadius = 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
type DecisionStatus = 'ALLOW' | 'DENY' | 'CHALLENGE_REQUIRED'

interface PolicyInput {
  action: string
  taint_lineage: string[]
  attestation_scheme?: string
  amount?: number
  limit?: number
}

interface Decision {
  allow: boolean
  status: DecisionStatus
  reason: string
  blast_radius: BlastRadius
  output_taint_lineage: string[]
}
```

### 2.2 `reason_code`

Additive only — `reason` is untouched. `reason_code` is the stable,
machine-routable twin: lowercase snake_case, one token per distinct Rego
rule outcome (e.g. `default_deny_unmatched_action`,
`verified_internal_local_read`, `untrusted_lineage_blocks_egress`,
`spend_above_cap_requires_stepup`, `attestation_scheme_missing`). A gateway
branches on `reason_code`; a human reads `reason`.

### 2.3 Challenge payload (`CHALLENGE_REQUIRED`)

HTTP: `401` + `WWW-Authenticate: Airlock realm="<policy_bundle_id>",
scheme="<comma-joined accepted attestation_scheme values>",
nonce="<base64url, 16 bytes>", error="step_up_required"`.

JSON-RPC (extends the exact error shape `airlock-mcp-proxy.mjs` already
emits for any non-`ALLOW` decision):

```jsonc
{
  "jsonrpc": "2.0",
  "id": 7,
  "error": {
    "code": -32001,
    "message": "Airlock: CHALLENGE_REQUIRED -- HTTP 401 / MCP challenge-response required for scoped capability lease.",
    "data": {
      "allow": false,
      "status": "CHALLENGE_REQUIRED",
      "reason": "HTTP 401 / MCP challenge-response required for scoped capability lease.",
      "reason_code": "step_up_required",
      "blast_radius": "MEDIUM",
      "output_taint_lineage": [],
      "challenge": {
        "nonce": "4f2a9c7e1b6d0853",
        "accepted_schemes": ["SD-JWT+DPoP", "Noir/UltraHonk"],
        "expires_at": "2026-12-13T09:15:00Z"
      },
      "receipt": { /* CompactReceipt, §2.4 -- the proxy attaches one to every decision */ }
    }
  }
}
```

The client (or its PEP) obtains the appropriate proof — an SD-JWT+DPoP
assertion or a Noir/UltraHonk proof — **over that exact `nonce`**, replays
the identical `tools/call` once more with `_meta.airlock.attestation_scheme`
now populated, and the nonce consumed server-side on first use. This is the
replay-binding `§0.1` flags as currently missing.

### 2.4 `CompactReceipt` — the wire-weight receipt

Distinct from (and derived from) the full `ContestabilityReceipt` the UI
already builds and lets a user download. The full bundle — receipt + full
JWK + signature — stays exactly as it is today for the one-time download
case. `CompactReceipt` is the per-call wire version, addressing `§0.2`:

```ts
interface CompactReceipt {
  v: 1
  rid: string            // sha256Hex(canonicalStringify(receipt)) — matches Airlock-Receipt-Id
  act: string             // PolicyInput.action
  dec: 'A' | 'D' | 'C'     // ALLOW | DENY | CHALLENGE_REQUIRED, 1-byte wire code
  br: 'N' | 'L' | 'M' | 'H' | 'C'  // blast_radius, 1-letter code
  tl: string[]             // output_taint_lineage
  sig: string              // base64url, signCanonicalJson(privateKey, canonical) over the full receipt
  kid: string               // jwkThumbprint(publicKeyJwk) — RFC 7638, NOT the JWK itself
  ts: string                 // issued_at, ISO 8601
  us: number                  // latency_us
}
```

A verifier that only has `kid` resolves the full public key out of band —
e.g. `GET /.well-known/airlock/keys/{kid}.jwk` — the same pattern OIDC uses
for JWKS, so the common case never ships a full EC public key's `x`/`y`
coordinates on every call.

The stdio reference PEP, `scripts/airlock-mcp-proxy.mjs`, implements this
today without an HTTP server: at startup it writes its public key to
`.well-known/airlock/keys/{kid}.jwk` next to itself (serve that folder
statically and it is the lookup above), and it appends every full receipt
to `airlock-receipts.ndjson` as `{ rid, kid, receipt }`. A verifier finds
the full receipt by `rid`, checks `sha256Hex(canonicalStringify(receipt))
=== rid`, then checks `sig` against the key `kid` names.

## 3. 1-RTT handshake

```
Client/PEP                                    Server + policy.wasm
    |-- tools/call, _meta.airlock=PolicyInput ---->|
    |                                               |-- evaluate(input) locally, in-process
    |                                               |   (no network call-out to a decision
    |                                               |    service -- this is the whole point)
    |<-- result, _meta.airlock=Decision+rid --------|   [ALLOW: 1 RTT total]
    |<-- JSON-RPC error, data=Decision -------------|   [DENY: 1 RTT total]
    |<-- JSON-RPC error, data=Decision+challenge ---|   [CHALLENGE_REQUIRED: 1 RTT]
    |
    | (step-up path only, not the default path:)
    |-- same tools/call, attestation over nonce --->|
    |<-- result or DENY -----------------------------|   [+1 RTT, step-up path only]
```

The happy path (`ALLOW`/`DENY`) is always exactly the 1 RTT the call would
have taken anyway — Airlock adds header/`_meta` weight and one local WASM
evaluation, not a network hop. Only the `CHALLENGE_REQUIRED` path costs a
second round trip, and only when the policy actually requires a step-up.
This repo's own `scripts/airlock-mcp-proxy.mjs` already proves the
zero-call-out half of this claim for stdio MCP today.

## 4. Trust boundary (restated for the wire)

The **PEP** is whatever process terminates this handshake: the stdio proxy,
a browser extension's service worker, an Envoy Wasm filter, a Cloudflare
Worker. The PEP is responsible for:

- Verifying any `attestation_scheme` proof (SD-JWT signature + DPoP proof-
  of-possession, or a Noir/UltraHonk ZK proof) **before** setting
  `attestation_scheme` on the `PolicyInput` it hands to `policy.wasm`.
- Minting and single-use-consuming the `challenge.nonce`.
- Holding the `ECDSA P-256` signing key as a non-extractable `CryptoKey`
  (browser/worker contexts) or equivalent process-local key material
  (Node/edge contexts) — the policy engine itself never sees key material,
  only the PEP signs.

`policy.wasm` / `airlock.rego` never changes on this account: it continues
to trust `attestation_scheme` as an already-verified claim, exactly as
documented in the repo today. The wire spec's only job is saying, in one
place, which hop did that verification before the field was ever set.

## 5. Known scaling note (not a defect)

Per-call `ECDSA P-256` signing and canonicalization is synchronous and
single-digit-millisecond. For a gateway doing this at high QPS, two valid
options — neither implemented here, both left as a deployment choice: (a)
sign receipts asynchronously and deliver `rid` immediately with the
signature resolvable slightly later via the `kid`/`rid` lookup endpoint, or
(b) batch multiple decisions under one signature (a Merkle root per
batch, each receipt carrying an inclusion proof instead of its own
signature). Neither is required for the 1-RTT claim in `§3` to hold at
demo/CLI/single-tenant scale; both become relevant only past a QPS
threshold this repo has not needed to cross.

## 6. Runtime substrate (non-normative)

Nothing in §§1–4 depends on a particular runtime: any implementation that produces the
same canonical encoding, digests and ECDSA P-256 signatures interoperates. The reference
implementation runs on Tarmac (`@airlock/tarmac`, Apache-2.0), an open browser-enclave
substrate that keeps the compiled policy, the signing key and the receipt log in an
isolated worker. In it, canonicalization, hashing, signing, the hash-chained receipt log
and policy evaluation come from Tarmac; this repository's `airlock-protocol/wire` module
adds the codes, payload shapes and handshake defined above. The dependency points one
way: Tarmac does not depend on this protocol, and this protocol depends on no layer built
above it.
