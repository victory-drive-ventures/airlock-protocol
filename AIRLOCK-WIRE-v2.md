# AIRLOCK-WIRE-v2

AIRLOCK-WIRE-v2 extends [AIRLOCK-WIRE-v1](AIRLOCK-WIRE-v1.md). Everything in v1 stays
normative and unchanged: `PolicyInput`, `Decision`, `reason_code`, the challenge, the
`CompactReceipt`, the 1-RTT handshake and the trust boundary. v2 adds wire shapes for three
primitives and one receipt type:

| § | Primitive | What it adds on the wire |
|---|---|---|
| 2 | **Reef** | `ReefTaintEnvelope`: signed taint provenance stamped *before* ingress |
| 3 | **Visa** | `VisaCapabilityToken` + `DpopProofHeader`: short-lived capability, sender-constrained by DPoP |
| 4 | **Jetway** | `JetwayToolTunnel`: one schema-validated tool call carrying its Visa, DPoP proof and Reef lineage |
| 5 | Selective disclosure | `SelectiveDisclosureReceipt`: Merkle-committed claims an auditor can check without seeing raw PII, PHI or deal data |
| 8 | Attested receipts, governance | in-toto v1 / DSSE / PEP 740 receipt attestations; marking, tool, SSRF, pre-flight and ML-BOM decisions (v2.2) |
| 9 | Execution integrity | idempotency keys, bounded loops with Continue-As-New, bounded retrieval, field-level citations, transitive impact gate (v2.3) |

Reference implementation: `src/wire/primitives.ts` (exported from `airlock-protocol/wire`)
on `@airlock/tarmac` 1.2.0 (`@airlock/tarmac/primitives`). Policies:
`policies/primitives/airlock_primitives.rego`. Status: draft, local design artifact.

All signatures are ES256 (ECDSA P-256, SHA-256, IEEE P1363 `r||s`, base64url), made with
non-extractable keys. A `kid` is the RFC 7638 thumbprint of the key it names, except for the ML-DSA
keys of ledger seals, whose `kid` is defined with the `pq` field below.
Canonical JSON is v1's sorted-key encoding.

## 1. What v2 fixes in v1

1. **Taint was asserted, not proven.** In v1, `taint_lineage` is a list the caller fills
   in. Reef signs the origin of every payload at ingress and links derived payloads to their
   parents by hash, so the PEP derives `taint_lineage` from signed evidence.
2. **Step-up was the only capability mechanism.** v1's challenge proves a principal was
   present once. A Visa is a scoped capability that lasts at most 15 minutes. It is bound
   to a key the holder cannot export, and the holder proves possession on every call.
3. **Tool calls had no schema at the boundary.** v1 governs an action name. A Jetway frame
   fixes the whole call shape (exact key set, bounded size and depth; descriptions never
   consulted). It executes only after admission.
4. **Receipts were all-or-nothing.** A v1 receipt can be verified only by seeing all of
   it. A selective-disclosure receipt lets a verifier check chosen claims and learn that
   the others exist, without seeing them.

## 2. Reef: `ReefTaintEnvelope`

```ts
interface ReefStamp {
  v: 1
  origin: 'untrusted/external' | 'trusted/internal'
  source: string            // display label, e.g. "web:example.com"; never trusted
  contentSha256: string     // SHA-256 of canonical(payload)
  parents: string[]         // lineageHash of each parent, sorted
  ts: string
  kid: string
  lineageHash: string       // SHA-256(canonical({v, origin, source, contentSha256, parents, ts, kid}))
  sig: string               // ES256 over lineageHash
  publicKeyJwk: JsonWebKey  // public members only
}

interface ReefTaintEnvelope<T> {
  v: 2
  typ: 'airlock.reef'
  payload: T
  stamp: ReefStamp          // over this payload
  ancestors: ReefStamp[]    // every stamp it derives from, oldest first
}
```

**Evaluation is fail-closed.** The lineage is `untrusted/external` if any of these holds:
no stamp at all; a stamp that fails its hash, kid or signature check; a stamp from a key
the PEP has not pinned; a parent hash missing from the envelope; or any ancestor that is
itself `untrusted/external`. Taint only propagates forward, so a summary of a scraped
page is still external. The result maps onto v1 tags (`trusted/internal` →
`INTERNAL_VERIFIED`, otherwise `UNTRUSTED_EXTERNAL`).

HTTP binding (§1.3, new): `Airlock-Reef-Origin`, `Airlock-Reef-Lineage` (the stamp's
`lineageHash`), `Airlock-Reef-Parents` (comma-separated). The full envelope travels in the
body or out of band.

Policy: `data.airlock.primitives.reef_decision`. An untrusted lineage never reaches a
sink (`mcp.network.post_webhook`, `mcp.payments.transfer_funds`,
`mcp.auth.delegate_capability`, `mcp.storage.write`, `mcp.code.execute`): it gets
`reef_untrusted_blocks_sink`, `CRITICAL`. A sink also needs fully verified lineage
(`reef_unverified_blocks_sink`). A payload with no stamp is denied (`reef_unstamped`).

## 3. Visa: `VisaCapabilityToken` and `DpopProofHeader`

A Visa is a compact JWS:

```
header  { "alg": "ES256", "typ": "visa+jwt", "kid": <issuer kid> }
claims  { "iss": <issuer kid>, "sub", "scope": [..], "iat", "nbf", "exp", "jti",
          "cnf": { "jkt": <RFC 7638 thumbprint of the holder's DPoP key> } }
```

`scope` entries are `tool:<name>` or `action:<class>`. There is no wildcard.
`exp - iat` is at most 900 s, and the reference issuer defaults to 120 s.
Policy `data.airlock.primitives.visa_issue_decision` caps privileged scopes
(`action:mcp:privileged`, `action:mcp:egress`, `action:osquery:mutation`) at 120 s and
refuses any Visa without `cnf.jkt`.

Every request that presents a Visa also carries a fresh DPoP proof (RFC 9449):

```ts
interface DpopProofHeader { typ: 'dpop+jwt'; alg: 'ES256'; jwk: { kty: 'EC'; crv: 'P-256'; x; y } }
// claims: { jti, htm, htu, iat, ath = base64url(SHA-256(visa)) }
```

HTTP binding: `Authorization: DPoP <visa>` and `DPoP: <proof>`. A `Bearer` Visa is
rejected. The PEP honours a Visa only when **all** of these hold:

- the Visa signature verifies under a pinned issuer key, and the current time is within
  `nbf`..`exp` (5 s leeway);
- the DPoP signature verifies under the header `jwk`, which has no private members;
- `htm` and `htu` match the request (`htu` without query or fragment);
- the proof is at most 60 s old, its `jti` was not seen before (replay cache), and its
  `ath` binds this exact Visa;
- the thumbprint of the DPoP `jwk` equals `cnf.jkt`.

So a leaked Visa is useless without the non-extractable private key, and a leaked proof
works at most once, for one method and one URI.

## 4. Jetway: `JetwayToolTunnel`

```ts
interface JetwayRequestFrame  { v: 1; kind: 'jetway.request';  id; tool; action; args }
interface JetwayResponseFrame { v: 1; kind: 'jetway.response'; id; ok; result? ; error?: { code; message } }
interface JetwayToolTunnel    { v: 2; frame: JetwayRequestFrame; visa: string; dpop: string; reef: ReefStamp[] }
```

Frames have an exact key set, `id` matching `[A-Za-z0-9_-]{8,64}`, a known `action`
class, `args` as a plain object, a 64 KiB limit and a nesting depth of at most 16.

### 4.1 MCP binding

```json
{ "jsonrpc": "2.0", "id": 7, "method": "tools/call",
  "params": { "name": "<tool>", "arguments": { ... },
              "_meta": { "airlock": { "jetway": { "v": 2, "id": "<frame id>", "action": "<class>",
                                                  "visa": "<jws>", "dpop": "<jws>", "reef": [ <ReefStamp>, ... ] } } } } }
```

### 4.2 Admission

The PEP admits a frame only if it validates, the Visa is bound per §3, the Visa's scope
covers `tool:<name>` or `action:<class>`, and Reef evaluated the argument lineage. On top
of that, untrusted lineage never reaches a write, egress, privileged or mutation class.
The compiled admission policy is `tarmac/primitives/jetway/decision` in
`@airlock/tarmac`. It can only tighten the built-in checks, never relax them.

An admission is single-use, bound to the canonical frame, and cannot be forged. If the
frame changes after admission, execution is refused. Non-`ALLOW` outcomes reuse v1's
JSON-RPC error (`-32001`, `error.data` = the decision).

## 5. Selective-Disclosure receipts

```ts
interface SelectiveDisclosureHeader {
  v: 1; typ: 'airlock.sd-receipt'
  rid: string | null      // optional binding to a v1 CompactReceipt
  claims: number          // claim count; claim NAMES are not in the header
  root: string            // Merkle root over the claim leaves
  iat: string; kid: string
}
interface SelectiveDisclosureReceipt { header; sig /* ES256 over canonical(header) */; publicKeyJwk }
```

- **Leaves.** Each leaf is `canonical({name, class, salt, value})`, with a 128-bit random
  salt per claim. Leaves are sorted by name. The tree is RFC 9162-style: leaf =
  `SHA-256(0x00‖leaf)`, node = `SHA-256(0x01‖l‖r)`, and an odd node is promoted, not
  duplicated. Each inclusion proof is pinned to its leaf position.
- **Classes.** `decision` and `metadata` may be revealed. `pii`, `phi` and `mna` are
  **never** revealed to any audience; they can only be *committed*, by sending the leaf
  hash and its proof. The salt makes a sensitive value infeasible to brute-force from its
  leaf hash.
- **Presentation.** `{ receipt, audience, disclosures[] }`. Each disclosure is either
  `revealed` (name, class, salt, value, proof) or `committed` (leaf hash, proof).
- **Verification.** The verifier holds no state and needs no network. It checks the
  kid/key binding, an optional pinned issuer, the header signature, and that every proof
  matches the header's claim count and root. It rejects any presentation that reveals a
  sensitive class.

Policy: `data.airlock.primitives.disclosure_decision` (input
`{audience, disclose[], classes{}}`) denies a reveal of `pii`, `phi` or `mna`
(`disclosure_sensitive_claim`, `CRITICAL`) and of any unclassified claim.

## 6. Trust boundary (v2 additions)

The PEP from v1 §4 now also: verifies Reef stamps against its pinned stamping keys; keeps
the DPoP `jti` replay cache and the pinned Visa issuer keys; and holds the subject's
selective-disclosure salts. The Rego policies receive only booleans and labels the PEP
has already verified. As in v1, they never see key material or check a signature.

## 7. v2.1 additions (hardening)

v2.1 adds two optional, backward-compatible checks. A v2 PEP that ignores them stays
conformant for calls that are not high-risk; a v2.1 PEP enforces both.

### 7.1 Step-up counter-signatures (`Airlock-Step-Up`)

A high-risk call (`mcp:privileged`, `mcp:egress`, `osquery:mutation`) carries, next to
its Visa and DPoP proof, a WebAuthn passkey assertion that approves that exact call:

- challenge = base64url(SHA-256(canonical({ actionDigest, nonce, exp }))), where
  `actionDigest` = SHA-256 hex of the canonical Jetway frame;
- the assertion is ES256 (COSE -7) and must set UP and UV;
- it travels as `Airlock-Step-Up: base64url(canonical JSON StepUpCounterSignature)` or as
  MCP `_meta.airlock.step_up` (same value).

The PEP verifies it with `@airlock/tarmac`'s `verifyStepUp` (clientData type, challenge,
origin, rpIdHash, flags, sign counter, signature) and passes booleans to
`step_up_decision`. A missing counter-signature gives `CHALLENGE_REQUIRED`; one made for
another action is a `CRITICAL` deny. Only an explicit `high_risk: false` waives the check.
The counter-signature is sealed into the decision receipt, so an auditor can re-verify it
offline from the passkey public key (`verifyCounterSignature`).

### 7.2 CRL-Lite revocation

A registry publishes a signed `tarmac.crl-lite/v1` Bloom filter of revoked ids as a
static file. The PEP verifies it (pinned key, signature, monotonic `seq`, `nextUpdate`)
and checks the three ids a Visa presentation rests on: the Visa `jti`, the issuer `kid`
and the holder's DPoP `jkt`. False positives against the generator's known-valid set are
listed as exceptions. `revocation_decision` denies when no list verified (`crl_unverified`)
or any of the three is revoked (`CRITICAL`). The checked ids never leave the PEP.

## 8. v2.2 additions (attested receipts and governance)

v2.2 is additive. A v1 `CompactReceipt` and every v2/v2.1 shape stay byte-for-byte the
same; a v2.1 PEP that ignores §8 stays conformant. Code: `src/wire/attestation.ts`,
`src/wire/governance.ts`; policy: `policies/primitives/airlock_governance.rego`.

### 8.1 Why

v1 receipts are signed JSON that Airlock's own verifier understands. Supply-chain tooling
already reads in-toto attestations, so v2.2 can also express a receipt in that form. It
also states as policy what an agent may do with marked data, which tools it may call, and
when a person must decide instead.

### 8.2 Execution-receipt attestations (in-toto v1 + DSSE + PEP 740)

- **Statement.** `_type: https://in-toto.io/Statement/v1`. Its `subject` is
  `{ name: "airlock-receipt:<rid>", digest: { sha256: rid } }`, plus the SHA-256 of a
  bound Selective-Disclosure header when one is attached. `predicateType` is
  `https://airlock.dev/attestation/execution-receipt/v1`. The predicate copies `rid`,
  `act`, `dec`, `br`, `tl` and `ts` from the CompactReceipt and adds `key_id`, `alg`,
  `revocation_epoch`, `local_inference`, `sd_root` and `bindings`
  (`x509_chain`, `webauthn_credential_id`, `hardware_quote`).
- **Envelope.** DSSE v1: the signature is computed over
  `PAE("application/vnd.in-toto+json", statement)`. It is ES256 (P1363) with a
  non-extractable key, and the signature carries `keyid`, `alg` and `revocation_epoch`.
  A single-signature envelope can be exported as a PEP 740 attestation object
  (`receiptAsPep740`).
- **No cipher-suite agility.** The verifier pins exactly one alg per key, and the envelope
  never chooses it. Two values exist: `ES256` and the post-quantum upgrade hook
  `ES256+ML-DSA-65`, which needs **both** an ES256 and an ML-DSA-65 signature over the
  same PAE. A verifier without an ML-DSA-65 implementation fails closed.
- **Revocation epoch.** Rotating a key raises its minimum epoch. A signature below that
  epoch is refused (`envelope_epoch`, `CRITICAL`).
- **Hardware quotes.** When inference ran on `127.0.0.1` over tainted context, the
  receipt can carry a WebAuthn or TPM 2.0 quote over `SHA-256(rid ":" nonce)`. With that
  quote, a third party can tie the decision to a specific device.
  `receipt_envelope_decision` denies tainted local inference without a bound quote.
- **Backward compatibility.** `verifyCompactReceipt` is unchanged. The attestation is
  checked separately (`verifyReceiptAttestation`) and must match the receipt field by field.

### 8.3 Marking-to-model allowlist (`marking_decision`)

Input: `{ markings: string[], endpoint: { kind, host?, region?, approved?, attestations{} } }`.
A local endpoint (`loopback` on `127.0.0.1`, or in-browser `webgpu`) accepts every marking.
Remote endpoints:

| Marking | Remote allowed when |
|---|---|
| `PHI` | US region, approved, `baa` attested |
| `PCI` | US region, approved, `pci_dss` attested |
| `CUI` | US region, approved, `fedramp_moderate` attested |
| `EAR` | US region, approved, `us_persons_only` attested |
| `ITAR` / `USML` | never: local only |
| `NONE` | approved |

Otherwise the decision is `CHALLENGE_REQUIRED` / `marking_downgrade_local`: the PEP answers
with a 401 / MCP `-32001` challenge, and the host scopes the session down to a
`127.0.0.1` model. Unknown or malformed markings are denied.

### 8.4 Tool default-deny, autonomy tiers, draft vs. commit (`tool_decision`)

- Only JSON-RPC `tools/call` is admitted. A tool must be **pinned** with an autonomy tier,
  the SHA-256 of its argument JSON Schema, and a recipient allowlist. Anything unpinned is
  denied.
- **Autonomy tiers.** `A1` read-only, `A2` local draft, `A3` reversible in-tenant writes,
  `A4` irreversible or cross-tenant writes, `A5` self-modifying. A tool above the
  session's tier is denied, and `A5` never runs autonomously.
- **D4 self-modification.** A call whose targets match Rego files, MCP configuration,
  agent settings, skills or Semgrep rules is denied (`CRITICAL`), whatever its tier.
- **Draft vs. commit.** Drafting is free. A commit verb (`commit`, `submit`, `transfer`,
  `publish`, `send`, `delete`, `merge`, `deploy`) gets `CHALLENGE_REQUIRED` until a
  hardware-key step-up (§7.1) verifies.

### 8.5 SSRF guard and per-action workload identity

- `ssrf_decision` denies cloud metadata hosts (`169.254.169.254` and its equivalents), all
  of `169.254.0.0/16`, `.local` and `.internal` names, the `localhost` / `::1` / `0.0.0.0`
  aliases, any `127.x` port not on the allowlist, and any public name the PEP has not
  resolved and checked.
- `delegation_decision` requires a fresh delegation claim for each `tools/call`. The claim
  is single-use, bound to the tool and to the tab or file it acts on, and verified.
  Static maker credentials are refused.

### 8.6 Pre-flight gate and Signed Escalation Briefs (`preflight_decision`)

Before a receipt is signed, a classifier returns a verdict (`ALLOW` | `ESCALATE` |
`QUARANTINE`), a `confidence` and a `threshold` (at least 0.5). Anything other than
`ALLOW` at or above the threshold is escalated or quarantined. An escalation sends a
**Signed Escalation Brief** inside the `-32001` challenge data, as a DSSE-wrapped in-toto
statement with predicate `.../escalation-brief/v1`. The brief contains the Rego rule id,
the taint lineage with source ids hashed, the pending call's tool, verb and argument names
(values hashed), and a field diff of hashes. It identifies what is waiting for approval
without revealing the data.

### 8.7 CycloneDX ML-BOM supply-chain gate (`mlbom_decision`)

The PEP maps a CycloneDX ML-BOM to facts (`mlbomWireInput`). Each component must be
signed, pinned to a SHA-256, match the bytes the host holds, be at least 30 days old, and
have a VEX state of `not_affected`, `fixed`, `false_positive` or none. Models must be
`pkg:huggingface/...` PURLs. Anything else is rejected unless a hardware-key signature
overrides the whole BOM (`mlbom_override`, `MEDIUM`).

## 9. v2.3 additions (execution integrity)

v2.3 makes multi-step agent runs safe to retry, bounded in length, and honest about where
their facts came from. Policy: `policies/primitives/airlock_execution.rego` (package
`airlock.primitives`). PEP helpers: `src/wire/execution.ts`. As in §8, Rego verifies no
digest or signature: the PEP recomputes and verifies, then hands Rego booleans.

### 9.1 Idempotency keys (`idempotency_decision`)

A Jetway `tools/call` carries `params._meta.airlock.execution`:

```json
{ "idempotency_key": "<64 hex>", "session_id": "s-1", "step_index": 3,
  "iteration_count": 3, "checkpoint_epoch": 0 }
```

`idempotency_key` is `SHA-256(canonical({v: 1, session_id, step_index, tool, args}))`
using the v1 canonical JSON. The PEP recomputes it from the call it is about to execute, so a
key cannot be reused for different arguments (`idempotency_key_mismatch`). A key the PEP has
already executed is refused for a mutating call (`idempotency_duplicate_mutation`). The PEP
returns the original receipt instead, so a retried step after a crash never charges, sends or
writes twice. Read-only calls may replay (`idempotency_replay_read`). Calls are mutating unless
the PEP says otherwise.

### 9.2 Bounded loops and Continue-As-New (`iteration_decision`)

`iteration_count` must stay below `limits.max_iterations` (integer 1..1000, default 25). At the
cap the run must checkpoint (`continue_as_new_required`). A `ContinueAsNewCheckpoint` commits to
`{session_id, from_epoch, to_epoch = from_epoch + 1, carried_state_sha256, last_receipt_rid}`;
the next epoch starts with `iteration_count = 0` and is admitted only once the PEP has verified
the checkpoint receipt (`checkpoint_unverified`, `checkpoint_carried_iterations`). An epoch
older than the session's is a stale branch of the run (`checkpoint_epoch_regressed`).

### 9.3 Bounded retrieval (`retrieval_decision`)

External content enters a context window only as a `BoundedRetrievalEnvelope`: the query and
its SHA-256, an https source and its domain, `text/plain` or `text/markdown`, and a list of
highlights, each with its SHA-256. It is admitted only if:

- the domain is on the pinned allowlist (exact or subdomain);
- no highlight contains markup or script (tags, `javascript:`, inline handlers);
- every highlight contains a query term and every hash checks out (`query_bound`);
- there are at most `max_highlights` (default 8) and `max_chars` (default 4000).

This keeps raw HTML and JavaScript, and with them most indirect prompt injection, out of the
context, and caps the tokens spent on retrieval.

### 9.4 Field-level citations (`citation_decision`)

A structured tool output is a `CitedToolOutput`: `fields` plus `citations`, keyed by the JSON
Pointer (RFC 6901) of each leaf, each naming a `source_url` and the `quote_sha256` of the
highlight the value came from. Every leaf must be cited (`citation_missing`). Every source
must be one the session admitted under §9.3 (`citation_unknown_source`), and every quote hash
must match one of that source's highlights (`citation_quote_mismatch`).

### 9.5 Transitive impact gate (`transitive_impact_decision`)

A code-edit tool call carries a precomputed blast radius from a static dependency analyzer:
`impacted_markings` (`PCI`, `HIPAA`, `PHI`, `CUI`, `ITAR`, `USML`, `EAR`), the shortest
dependency paths to them, the graph digest and the revision it was built from. Rules:

- No metadata, or a graph built from another revision: deny (fail closed).
- `ITAR` / `USML` reached: deny unless the actor holds a U.S.-person attestation.
- Any restricted marking reached: `CHALLENGE_REQUIRED` until a hardware security key
  (`authenticator_attachment: cross-platform`, user verified) completes a §7.1 step-up.
- Otherwise allow.

## 10. v2.4 additions (multi-principal governance)

Additive, like §7-§9. Policy: `policies/primitives/airlock_principals.rego` (package
`airlock.primitives`). Code: `src/wire/principals.ts`. Rego verifies no signature; the PEP
verifies grants, receipts and lists and hands in facts. No I/O: identity providers, HR
systems, HSMs and ML-DSA implementations are host adapters.

### 10.1 Policy cascade and principal grants (`cascade_decision`)

Four layers, evaluated independently: organization, department, team, then the principal
grant. Each org/dept/team layer returns `ALLOW`, `DENY`, `CHALLENGE` or `ABSTAIN`. Combining
is fixed:

- the organization layer must have evaluated (`cascade_org_missing`);
- an unknown status is malformed (`cascade_malformed`);
- the first `DENY`, org first, wins with that layer's `reason_code`: a lower layer can only
  tighten, never widen;
- at least one layer must say `ALLOW`, or the call is denied (`cascade_no_allow`, v2.7; before it,
  a grant alone allowed a call every layer abstained on). A `CHALLENGE` adds a step-up to an
  `ALLOW` and never grants on its own, so turning an `ABSTAIN` into a `CHALLENGE` cannot widen;
- the call then needs a `PrincipalGrantEnvelope` that is present, verified as signed by its
  named grantor, unrevoked, inside its window and issued to this principal for this resource;
- grant modes are ordered `view` < `interact`; a mutating call (the default) needs `interact`;
- any `CHALLENGE` layer then requires a step-up; otherwise allow.

The grant facts also carry the verified grant's `grantee` and `grantor` (null unless its signature
verified). `cascade_decision` ignores them; a policy that composes the cascade with other decisions
uses them to bind those decisions to the same principals (v2.7).

A `PrincipalGrant` (predicate `https://airlock.dev/attestation/principal-grant/v1`) names
grantor, grantee, one resource URI (no wildcards), mode, the grantor's cascade path, a window
of at most 30 days and, optionally, the WebAuthn credential that approved it.

Directory sync is a normalized, sequence-ordered event stream (`upsert`, `offboard`) that a
host derives from its identity provider (OIDC/SCIM, an agent-identity registry, an HR
offboarding feed). Offboarding is permanent for that principal and revokes every grant it
issued or holds. A grant also dies when its grantor moves out of the cascade path it was
issued under.

### 10.2 High-watermark taint graph (`taint_flow_decision`)

Markings: `PHI`, `PCI`, `CUI`, `ITAR`, `USML`, `EAR`. Nodes are agents, shared workspaces
(OPFS), the clipboard, messages and sinks; edges are persistent hand-offs, so taint that
arrives later still flows. Taint only grows. A release from a node to a sink is allowed when
the sink is cleared for every marking the node carries, or when a verified declassification
receipt covers the rest; otherwise it is `taint_laundering_blocked`. This is the case where
agent A summarizes regulated data for a lower-privilege agent B to export.

A `DeclassificationReceipt` (predicate `.../declassification/v1`) is signed by a human
approver's key, which the verifier holds in a human-only key set, and binds the source node,
the sink, the covered markings and the SHA-256 of the exact content released.

### 10.3 Semantic tool inspection (`tool_semantics_decision`)

The PEP infers a tool's capabilities (`read`, `write`, `delete`, `exec`, `payment`,
`credential`, `egress`, `admin`) from its name and input-schema property names with a fixed
lexicon. Descriptions are attacker-controlled and ignored. A tool that claims to be read-only
(`readOnlyHint` or a declared `read` effect) but whose interface implies a destructive
capability is denied (`tool_capability_mismatch`). `delete`, `exec`, `payment`, `credential`
or `admin` otherwise needs a step-up.

### 10.4 Dwell time on escalation briefs (`escalation_dwell_decision`)

The PEP scores risk 0-100 from blast radius, markings, irreversibility, egress and tool
novelty. Approving a verified Signed Escalation Brief (§8.6) faster than
`2000 + 80 * risk` ms is a rubber stamp and is challenged again. At risk 70 or above, the
side-by-side diff must have been opened.

### 10.5 Velocity restrictor plates (`velocity_decision`)

Per autonomy tier (§8.4), actions and value per window are capped:

| Tier | Actions | Value |
|---|---|---|
| A1 | 5 | 0 |
| A2 | 20 | 100 |
| A3 | 60 | 1,000 |
| A4 | 200 | 10,000 |
| A5 | 1,000 | 100,000 |

Before the plates: the sanctions list must be verified (signed by a pinned publisher, before
its `next_update`), a counterparty in a listed jurisdiction is denied (`CRITICAL`), and when
data-residency regions are set, egress outside them is denied.

### 10.6 Hybrid post-quantum receipts and key custody

Two receipt profiles, chosen by the verifier's key pin, never by the envelope:

- `ES256`: unchanged.
- `CNSA2-HYBRID`: alg `ES256+ML-DSA-65` (FIPS 204). Both the ES256 signature and the
  ML-DSA-65 signature over the same DSSE PAE must verify. Airlock ships no ML-DSA
  implementation: `webCryptoPqSigner` and `runtimePqVerifier` use the runtime's WebCrypto
  (Node 24+), and a host can supply its own verifier instead. `strictPqVerifier` wraps either
  with FIPS 204 size checks (1952-byte public key, 3309-byte signature) and fail-closed error
  handling. A hybrid pin
  refuses ES256-only envelopes. The profile name is an identifier, not a compliance claim:
  CNSA 2.0 requires ML-DSA-87, so this profile does not meet it.

Ledger seals made by the `airlock` CLI can carry a second signature in an optional `pq` field,
`{ alg: "ML-DSA-65", kid, publicKeySpki, sig }`. With `H = SHA-256("airlock-seal/v1|" ‖ canonical(seal
without pq and sig))` in hex, `pq.sig` is ML-DSA-65 over `"tarmac.horizon/v1|" ‖ H`, and `kid` is
`mldsa65:` plus the SHA-256 of the SPKI. The ES256 `sig` covers the seal including `pq`, so a verifier
that does not know the field still checks it. A present `pq` that does not verify fails the ledger; one
that the runtime cannot check is reported, never counted as verified. The alternative `alg` is
`"ML-DSA-87"`: then `H` and the `kid` use SHA-384 (`mldsa87:`), and the seal must carry `sha384`, the
SHA-384 of the exact ledger lines it covers, each ending in a newline. `publicKeySpki` is the base64url
of the DER SPKI. The same key as an RFC 9964 JWK is `{ kty: "AKP", alg, pub }`, where `pub` is the base64url
of the SPKI without its first 22 bytes, the DER header. Without a pinned key, neither
signature shows who made the seal.

Key custody: `deriveCustodyKey` turns a WebAuthn PRF extension output into a non-extractable
AES-GCM key (HKDF-SHA-256, salted with the credential id, purpose as info), which seals the
ML-DSA secret key at rest. HSM attestation is a host hook (`HsmAttestationVerifier`) bound to
the key's JWK thumbprint and a nonce; any error counts as not attested.

Escrow dispute receipts (predicate `.../escrow-dispute/v1`) carry two signatures over one
payload. They verify only when the buyer's pinned key and the vendor's pinned key, from
disjoint key sets, both verify.

## 11. v2.5 additions (OSI layer controls)

One entrypoint, `airlock/osi/decision` (`policies/primitives/osi_layer_controls.rego`, package
`airlock.osi`), classifies a check by layer and returns `{layer, allow, status, reason_code}` with
`layer` in `L3/L4`, `L6`, `L7`. It composes existing decisions and adds no new trust source.

- **L3/L4** (`layer: "l3_l4"`): a proxy that terminates TLS, or whose `kind` is `cloud_swg`,
  `tls_inspection`, `casb_inline` or `cloud_mitm`, is refused (`osi_l4_cloud_mitm_proxy`), even on
  loopback. Any other proxy must be `127.0.0.1` (`osi_l4_remote_proxy`). The target then goes through
  §8.5 `ssrf_decision` unchanged (metadata range, `.local` / `.internal`, loopback allowlist).
- **L6** (`layer: "l6"`): the envelope must be canonical JSON, DSSE with payload type
  `application/vnd.in-toto+json`, a pinned suite (`ES256` or `ES256+ML-DSA-65`) whose algorithm came
  from the key pin, never the envelope, and it must carry a taint-provenance array (empty is allowed;
  absent is not). Codes `osi_l6_not_canonical`, `osi_l6_not_dsse`, `osi_l6_suite`,
  `osi_l6_alg_from_envelope`, `osi_l6_no_provenance`, `osi_l6_ok`.
- **L7** (`layer: "l7"`): the receipt must be sealed before dispatch (`osi_l7_receipt_after_dispatch`);
  then the gate's own `allow` / `reason_code` pass through. No gate decision is `osi_l7_no_gate_decision`.
- Anything else is `osi_unknown_layer`. Every refusal is `DENY`.

`src/wire/osi.ts` builds the three inputs and exports `osiLayerOf(reason_code)`, a telemetry tag that
agrees with the layer the policy reports (checked against the compiled Wasm in `src/wire/osi.test.ts`).

## 12. Identity proofing and capability leases (v2.6; shared budgets v2.7)

### 12.1 IdentityProofClaim

A principal grant (§10.1, optional `identity_proof`) and an identity challenge (401 / MCP
JSON-RPC `-32001`, `data.airlock.required_identity`) carry an `IdentityProofClaim`:
`method` (only `document_verified` satisfies policy; `session`, `social` and `email` never do),
`provider` (opaque, pinned by the host), `ial` and `aal` (NIST SP 800-63; IAL2 and AAL2 minimum),
`subject_hash` (SHA-256 of salt + provider subject id), `verified_attributes_digest` (SHA-256 of
the canonical attribute set), `expires_at`, and `key_binding` (WebAuthn credential id with the PRF
extension and user verification). The protocol is provider-neutral: the host verifies the
provider's signature and passes the outcome; raw identity attributes never travel.

`airlock/identity/decision` requires dual attestation when `data_classes` contains IP, FINANCIAL,
PHI, CUI or ITAR (or is missing): a proofed identity and the *same* PRF hardware key that
counter-signed the request (`counter_signature_credential_id`). Codes: `idp_not_required`,
`idp_missing`, `idp_login_method_rejected`, `idp_ial_insufficient`, `idp_aal_insufficient`,
`idp_subject_unbound`, `idp_attributes_unbound`, `idp_expired`, `idp_no_hardware_prf`,
`idp_user_not_verified`, `idp_key_mismatch`, `idp_verified`. Refusals are `CHALLENGE_REQUIRED`.

### 12.2 Capability leases

A lease grants `actions` on `resources` until `expires_at` for at most `max_uses` uses, at
`delegation_depth` under `parent_lease_hash` (SHA-256 of the canonical parent lease).
`airlock/leases/decision` denies, in order: malformed input (wildcards included), a revoked
lease or ancestor (`revoked_chain`, fail-closed when absent), a missing or mismatched parent,
depth over `max_depth` or not parent + 1, a root with depth, then any escalation
(`child.actions` not a subset of the parent's, likewise `resources`, a later `expires_at`, more
`max_uses`), expiry, exhaustion, and an action or resource outside the lease. Revocation of a
lease revokes every descendant (`CapabilityLeaseManager.revoke`).

### 12.3 Shared use budgets (v2.7)

A lease's `max_uses` caps its whole subtree, not only the lease itself. The host carries two
counters with each lease: `uses` and `reserved`, the sum of the `max_uses` of every child
delegated from it. Both are required; a lease without them is `lease_malformed`. The input also
carries `admission`, a required boolean that is `true` when a lease is being issued or delegated
and `false` when it is used.

- On admission of a child, after the escalation checks, the child must fit in what its parent has
  left: `child.max_uses <= parent.max_uses - parent.uses - parent.reserved`, otherwise
  `lease_budget_exceeded`.
- A lease is exhausted (`lease_exhausted`) once `uses + reserved >= max_uses`, so a parent cannot
  spend what its children reserved.
- Reservations are not refunded when a child is revoked or runs out.

By induction down the tree, the uses of a lease and all its descendants never exceed its
`max_uses`. In v2.6 each lease counted only its own uses, so a holder could delegate any number of
children and the root's `max_uses` capped nothing. `CapabilityLeaseManager` keeps `reserved` and
treats a content-identical lease as the same lease: admitting it again returns it and reserves
nothing more. The Quint model `spec/quint/capability_leases.qnt` checks the subtree bound.
