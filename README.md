# AirLock Protocol

**A capability policy written in Rego, compiled to WebAssembly, and evaluated
entirely in your browser — every decision sealed into an independently
verifiable, ECDSA-signed receipt. Zero servers. Zero backend compute.**

![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)
![No backend](https://img.shields.io/badge/backend-none-brightgreen)

Patent pending. The specification and reference SDK are licensed under Apache-2.0.

**A guardrail, not a sandbox.** AirLock decides, and the agent's own software enforces the answer. See
[who enforces the block](plugins/README.md#who-enforces-the-block) and [SECURITY.md](SECURITY.md).

| | |
|---|---|
| Use it with your agent | [`@victorydriveventures/airlock-mcp`](https://www.npmjs.com/package/@victorydriveventures/airlock-mcp) on npm, source in [`packages/mcp`](packages/mcp) |
| **Answer your agent from your phone, available now** | [`npx -y @victorydriveventures/airlock-mcp@latest phone`](packages/mcp/README.md#answer-from-your-phone) |
| Check our records and claims yourself, in five minutes | [verification](verification/README.md) |
| Check that npm matches this source | [RELEASES.md](RELEASES.md) |
| **What is free, and what needs a paid product** | **[LICENSING.md](LICENSING.md): everything here is free, with no hidden gate** |
| Build it | [Building from source](#building-from-source) |
| See what we plan next, not built yet | [ROADMAP.md](ROADMAP.md) |
| Report a vulnerability | [SECURITY.md](SECURITY.md) |

**[Try the live demo](https://victorydriveventures.com/airlock/)**: nothing to install, and
nothing leaves your browser.

## Key ideas

- **Every agent action is checked before it runs.** A tool call stops at a policy
  enforcement point (PEP), and a written Rego policy allows it, refuses it or asks for a
  challenge.
- **Every decision gets a signed receipt.** Allowed or refused, the receipt is signed on
  the device, and anyone can verify it offline. The proxy signs before it forwards a call. The agent
  hooks save the decision before the call runs, and sign when the agent's turn ends.
- **Permissions are task-scoped and expire.** A *Visa* is a short-lived capability for one
  task, bound to the holder's key with DPoP, so a stolen token is useless anywhere else.
- **Authority only shrinks down a delegation chain.** A sub-agent can only get a narrower
  permission than its parent, and revoking the parent revokes everything below it.
- **Data carries its origin.** A *Reef* envelope stamps where data came from, and unstamped
  data is treated as high risk. A *Jetway* is the MCP tool call that carries the Visa, its
  key proof and that lineage together.

---

## What this is

AirLock Protocol demonstrates a capability-authorization model for AI
agent/MCP tool calls: a small set of [Open Policy Agent][opa] Rego rules decide
whether an action (e.g. "post to a webhook", "read local storage", "extract a
page's DOM") is allowed, denied, or needs a challenge — based on the taint
lineage of the data involved and, where relevant, a cryptographic attestation.

The policy is compiled once to a WebAssembly module (`policy.wasm`) and shipped
as a static asset. The browser loads and evaluates it directly via
[`@open-policy-agent/opa-wasm`][opa-wasm] — there is no server in the request
path for a single decision. Every evaluation is timed, hashed, and signed
client-side with an ephemeral ECDSA P-256 key into a **Contestability
Receipt**, so the decision can be checked later, by anyone, without trusting
the page that produced it.

```
 Write policy   Compile to WASM   Ship to browser   Sign every decision
 (Rego)     →   opa build -t wasm →  no server in   →  ECDSA P-256,
                                     the loop          verifiable offline
```

## Why this architecture

- **Zero backend compute.** The entire app is static files (`vite build`) plus
  a client-evaluated WASM module. There is nothing to operate, scale, or
  compromise server-side for the authorization decision itself.
- **Contestability over trust.** A decision isn't useful if you have to trust
  the system that made it. Every receipt can be downloaded and verified
  completely offline with [`verify.mjs`](#independent-verification) and
  nothing but the public key printed in the app — see the Drop-in Artifacts
  tab.
- **Honest about trust boundaries.** `attestation_scheme` is treated by the
  policy as an already-verified claim from upstream middleware, not something
  Rego itself cryptographically checks — this is documented in the policy and
  called out in the UI, not glossed over.

## Security model

| Property | How it's achieved |
|---|---|
| Decisions are policy-as-code, not ad hoc logic | `policies/airlock.rego`, covered by `policies/airlock_test.rego` (88 `opa test` cases for this core policy; 343 across every policy in `policies/`) |
| Decisions are reproducible | Deterministic Rego, no side effects, no hidden state |
| Decisions are tamper-evident | Each receipt is canonicalized (sorted-key JSON) and ECDSA-P256/SHA-256 signed before display |
| Receipts are independently verifiable | Public key + signature + canonical receipt can be checked offline, in any language, without this app running — see `verify.mjs` |
| Taint actually propagates | Every decision returns `output_taint_lineage`, computed by the policy, not just described in prose |

**Known, documented limitation:** `attestation_scheme` in the `delegate`
scenario is a bare string the policy trusts at face value. In a real
deployment this field must only ever be populated *after* a gateway or
middleware layer has independently verified the underlying SD-JWT+DPoP or
zero-knowledge proof. Rego has no way to verify that proof itself from inside
a browser sandbox, and this project doesn't pretend otherwise.

## Independent verification

Every scenario's "download receipt" button produces a self-contained JSON
bundle: the receipt, its ECDSA signature, and the public key that signed it.
Verify it completely offline, with no dependency on this app or its author:

```sh
node verify.mjs airlock-receipt-exfil-block.json
```

The script (shown in full in the **Drop-in Artifacts** tab) re-derives the
canonical bytes and checks the signature using Node's built-in WebCrypto —
nothing to install.

To check more than one receipt, use the [verification pack](verification/README.md): example records, policy questions with
known answers, a misbehaving MCP server, and a [threat model](verification/THREAT-MODEL.md).

## Use it with your agent

One package has every command, behind one fail-closed contract, and six thin wrappers connect it to agent clients:

- [`packages/mcp`](packages/mcp/README.md): the published package, `@victorydriveventures/airlock-mcp`. It connects agents, opens
  your receipts, runs the MCP server and has every command below.
- [`packages/cli`](packages/cli/README.md): the source of the commands. `airlock gate` decides one tool call (exit 0 allow, exit 2
  block), `airlock receipt` seals, checks, backs up and replays signed receipts, and `service`, `pin`, `lease`, `policy` and
  `commit` cover connected services, MCP servers, helper agents, policy checks and Git commits. `approve` lets a person allow one refused
  call, and `audit` copies receipts to a collector someone else runs ([AUDIT-COLLECTOR-v1.md](AUDIT-COLLECTOR-v1.md)).
- The site's **Connect** page (`src/components/AgentsPanel.tsx`) and the other sites read the same list, [`src/lib/agents.json`](src/lib/agents.json).
- [`plugins/`](plugins/README.md): Antigravity, Devin, GitHub Copilot, Codex, Claude Code and Grok Build (formerly Cursor).
- [`profiles/models/`](profiles/models/gemma4-edge.yaml): an optional local-model profile. No weights ship,
  and AirLock never calls a model.

```powershell
npm ci; npm run build:plugins   # after the steps in "Building from source"
$env:AIRLOCK_FAIL_CLOSED = "true"
'{"tool_name":"Bash","tool_input":{"command":"echo selftest"},"session_id":"airlock-selftest","_meta":{"airlock":{"taint_lineage":["UNTRUSTED_EXTERNAL"]}}}' | node ./packages/mcp/dist/index.js gate --hook pre-tool-use --fail-closed; if ($LASTEXITCODE -eq 2) { 'PASS: blocked' } else { throw "FAIL: exit $LASTEXITCODE" }
```

To put AirLock in front of a single MCP server, and to see what happens when something fails: [MCP-RELAY.md](MCP-RELAY.md). What it
costs in time, CPU and memory: [benchmarks/OVERHEAD.md](benchmarks/OVERHEAD.md).

AirLock decides, and the client enforces. Agent Plugins 1.1 leaves final enforcement to each client's
security settings, and some clients let a call through when a hook fails to run. See
[who enforces the block](plugins/README.md#who-enforces-the-block). To connect an agent, run
`npx @victorydriveventures/airlock-mcp connect <agent>`.

## Building from source

This repository uses [`tarmac-core`](https://github.com/victory-drive-ventures/tarmac-core), from a folder beside it, and
`npm ci` in both. You need Node.js 24:

```sh
git clone https://github.com/victory-drive-ventures/tarmac-core
git clone https://github.com/victory-drive-ventures/airlock-protocol
npm ci --prefix tarmac-core
cd airlock-protocol
npm ci
npm run build            # the site
npm run build:packages   # the npm package, in packages/mcp/dist
```

## Running locally

```sh
npm run dev       # vite dev server
npm run test      # vitest: crypto canonicalization, sign/verify, tamper detection
npm run lint      # oxlint
npm run build     # typecheck + production build
```

To rebuild `public/policy.wasm` after changing `policies/airlock.rego`:

```sh
npm run test:rego                      # policies/airlock_test.rego must pass
npm run build:policy                   # needs OPA 1.23.2 on PATH; other versions give other bytes
cp policies/airlock.rego public/airlock.rego
```

`npm run verify` runs every gate: Semgrep, `opa test`, Quint, `tsc -b`, vitest and Playwright. GitHub runs them
too, on every push and pull request (`.github/workflows/ci.yml`).

## Runtime substrate

Airlock is the protocol layer. Its runtime substrate is
[Tarmac](https://github.com/victory-drive-ventures/tarmac-core) (`@airlock/tarmac`, Apache-2.0), a
browser-enclave starter kit: canonical encoding, hashing, ECDSA P-256 signing, the
append-only receipt log and policy evaluation come from Tarmac, and this repo adds the
wire protocol on top (`airlock-protocol/wire`: 401/MCP challenge-response, compact
receipts, signed context-taint provenance). The dependency points one way: Tarmac
depends on nothing here, and this repo depends on nothing but Tarmac.

## AIRLOCK-WIRE-v2 (2.0.0)

[`AIRLOCK-WIRE-v2.md`](AIRLOCK-WIRE-v2.md) adds four wire shapes on top of v1, which is
unchanged:

- `ReefTaintEnvelope`: signed taint provenance, stamped before ingress.
- `VisaCapabilityToken` and `DpopProofHeader`: short-lived capabilities bound to a
  DPoP P-256 key.
- `JetwayToolTunnel`: a schema-validated MCP `tools/call` that carries its Visa, its
  DPoP proof and its Reef lineage.
- `SelectiveDisclosureReceipt`: Merkle-committed claims. PII, PHI and deal data are
  proven present without being revealed.

On one call they compose in this order. The client wraps its MCP `tools/call` in a
`JetwayToolTunnel` that carries the Reef envelopes for its arguments, its Visa, and a
fresh DPoP proof for this request. The PEP verifies the Reef stamps against pinned keys
and derives `taint_lineage` from them. It then binds the Visa to the DPoP key
(`cnf.jkt`, `ath`, `jti` replay) and admits the frame through `@airlock/tarmac`'s
`admitJetway`. The decision is sealed as a receipt, and a `SelectiveDisclosureReceipt`
can later prove chosen claims to an auditor without revealing the sensitive ones.

The contracts are in `src/wire/primitives.ts` and the policies in
`policies/primitives/airlock_primitives.rego`. Semgrep also runs Tarmac's shared
`semgrep/primitives.yml` rule pack.

### WIRE-v2.1 hardening (2.1.0)

[`AIRLOCK-WIRE-v2.md`](AIRLOCK-WIRE-v2.md) §7 adds two checks that sit in front of a Visa:

- **Step-up counter-signatures** (§7.1). A high-risk call also carries an
  `Airlock-Step-Up` header: a WebAuthn passkey assertion over the SHA-256 digest of this
  exact action, verified by `@airlock/tarmac`'s `verifyStepUp` (origin, rpIdHash, user
  presence and verification, sign counter, ES256 signature). Only an explicit
  `high_risk: false` waives it.
- **CRL-Lite revocation** (§7.2). Visa `jti`, issuer `kid` and holder `jkt` are checked
  against a signed, offline Bloom-filter list (`tarmac.crl-lite/v1`) that the client
  verifies before use (signature, monotonic `seq`, freshness). The checked id never
  leaves the device.

Code: `src/wire/hardening.ts` (header codec and Rego input builders). Policy:
`policies/primitives/airlock_hardening.rego` (`step_up_decision`, `revocation_decision`,
fail closed). `VITE_PUBLIC_DEMO=true` builds also define `__TARMAC_PUBLIC_DEMO__`, which
turns on Tarmac's `IS_PUBLIC_DEMO` static-edge mode, so the hosted demo runs over fixture
data only.

### WIRE-v2.2 attested receipts and governance (2.2.0)

[`AIRLOCK-WIRE-v2.md`](AIRLOCK-WIRE-v2.md) §8 is additive. v1 receipts are unchanged.

- **Attested receipts** (§8.2). A CompactReceipt can also be issued as an in-toto
  Statement v1 inside a DSSE envelope, exportable as a PEP 740 attestation. The verifier
  pins one alg per key (`ES256`, or the `ES256+ML-DSA-65` post-quantum hook), so there is
  no cipher-suite agility. Each signature carries a `revocation_epoch`. Local inference
  over tainted context can bind a WebAuthn or TPM quote to the receipt. A
  Selective-Disclosure receipt can be bound into the subject.
- **Governance decisions** (§8.3–§8.7). `marking_decision` checks PHI, PCI, CUI, ITAR/USML
  and EAR against the endpoint, and downgrades to `127.0.0.1` with a challenge.
  `tool_decision` covers default-deny tool pins, autonomy tiers A1–A5, the D4
  self-modification block, and draft vs. commit step-up. `ssrf_decision` and
  `delegation_decision` cover SSRF and single-use, per-action delegation.
  `preflight_decision` applies a bounded verdict and confidence threshold, and sends a
  Signed Escalation Brief when it escalates. `mlbom_decision` is the CycloneDX ML-BOM
  supply-chain gate. `receipt_envelope_decision` enforces alg and epoch pinning.

Code: `src/wire/attestation.ts`, `src/wire/governance.ts`. Policy:
`policies/primitives/airlock_governance.rego`. This repo
imports no LLM or ML library.

### WIRE-v2.3 execution integrity (2.3.0)

`AIRLOCK-WIRE-v2.md` §9 and `src/wire/execution.ts`, decided by
`policies/primitives/airlock_execution.rego`:

- **Idempotency keys** (`idempotency_decision`): SHA-256 over session, step, tool and
  canonical arguments, recomputed by the PEP. A mutation never runs twice.
- **Bounded loops** (`iteration_decision`): an iteration cap (default 25) and a verified
  Continue-As-New checkpoint to start the next epoch.
- **Bounded retrieval** (`retrieval_decision`): query-bounded plain-text highlights from
  pinned domains only; no raw HTML or script.
- **Field-level citations** (`citation_decision`): every output field cites an admitted
  highlight by hash.
- **Transitive impact gate** (`transitive_impact_decision`): edits whose dependency blast
  radius reaches PCI, HIPAA/PHI, CUI, ITAR/USML or EAR code need a hardware-key step-up;
  ITAR/USML also need a U.S.-person attestation.

### WIRE-v2.4 multi-principal governance (2.4.0)

`AIRLOCK-WIRE-v2.md` §10 and `src/wire/principals.ts`, decided by
`policies/primitives/airlock_principals.rego`:

- **Policy cascade** (`cascade_decision`, `CascadingPolicyResolver`): organization, department
  and team layers can only tighten; the call then needs a signed `view` / `interact` principal
  grant. Directory events (upsert, offboard) revoke grants on offboarding or a move.
- **Taint graph** (`taint_flow_decision`, `TaintPropagationGraph`): high-watermark PHI, PCI,
  CUI, ITAR, USML and EAR taint across agents, shared workspaces and the clipboard. Laundering
  through a lower-privilege agent is blocked unless a human signs a declassification receipt
  bound to the exact content.
- **Tool inspection** (`tool_semantics_decision`): read-only claims are checked against the
  tool's name and schema.
- **Dwell time** (`escalation_dwell_decision`): risk-scaled minimum review time on escalation
  briefs.
- **Velocity plates** (`velocity_decision`): per-tier action and value caps, a signed sanctions
  list and data-residency egress.
- **Hybrid post-quantum receipts**: `ES256+ML-DSA-65` pins (FIPS 204, host-supplied verifier),
  WebAuthn PRF key custody, HSM attestation hooks and dual-signed escrow dispute receipts.

## Layer mapping (OSI)

| OSI layer | What AIRLOCK-WIRE-v2 enforces | Section |
|---|---|---|
| 7 Application | HTTP 401 / MCP `-32001` challenge, tool default-deny, `tool_semantics_decision`, principal-grant cascade | §7, §8.4, §10.1, §10.3 |
| 6 Presentation | canonical JSON, taint provenance, in-toto/DSSE receipts with PEP 740 export, `ES256` and hybrid `ES256+ML-DSA-65` | §8.2, §10 |
| 5 Session | idempotency keys, bounded loops and Continue-As-New | §9.1, §9.2 |
| 4 / 3 | `airlock/osi/decision` L3/L4: no TLS-intercepting or remote proxy; `ssrf_decision`: `169.254.0.0/16` (incl. `169.254.169.254`), `.local`, `.internal`, loopback aliases; data-residency egress | §8.5, §10, §11 |

Every row is also tagged by `osiLayerOf(reason_code)` (§11) for telemetry.

The protocol installs no certificate and needs no proxy: trust is pinned per object (signed bundles, per-key
receipt algorithms, short-lived DPoP-bound Visas, CRL-Lite).

## Dependency checksum lock (2.4.1)

`vendor-lock.sha256.json` records a SHA-256 of every installed production package under
`node_modules/` plus a digest of `package-lock.json`'s dependency entries. `npm run vendor:check` recomputes it and
fails on any drift; `npm run vendor:lock` rewrites it after a deliberate dependency change. It pins
what is installed and copies nothing into the repo. Policy and rule counts are unchanged in 2.4.1.

## OSI layer controls (2.5.0)

`AIRLOCK-WIRE-v2.md` §11: one entrypoint, `airlock/osi/decision`, checks a call at L3/L4 (no
TLS-intercepting or remote proxy, then `ssrf_decision`), L6 (canonical DSSE, pinned suite, provenance
present) or L7 (receipt sealed before dispatch, then the gate verdict). `src/wire/osi.ts` builds the
inputs and tags telemetry with `osiLayerOf`. `opa test policies` was then 271/271 (25 new tests, 100%
coverage); the core `airlock.rego` suite is unchanged.

## Identity proofing and capability leases (2.6.0)

`AIRLOCK-WIRE-v2.md` §12. `airlock/identity/decision` requires a document-verified identity proof
(IAL2/AAL2, salted subject hash, attribute digest) bound to the same WebAuthn PRF + UV key that
counter-signed, for IP, FINANCIAL, PHI, CUI and ITAR mutations; session, social and email logins are
refused. `airlock/leases/decision` and `CapabilityLeaseManager` (`src/wire/leases.ts`) enforce
non-escalating delegation with cascading revocation. Both TS mirrors are fuzz-pinned to the compiled
Wasm (`src/wire/identity-leases.test.ts`). `opa test policies` was then 329/329 (58 new tests, 100% coverage).

## Shared lease budgets (2.7.0)

`AIRLOCK-WIRE-v2.md` §12.3. Delegating a child reserves its `max_uses` from what the parent has left
(`lease_budget_exceeded` when it doesn't fit), and a lease is exhausted once its own uses plus its
children's reservations reach `max_uses`. A whole subtree therefore never uses more than its root
allows. Lease inputs now require `reserved` on each lease and an `admission` flag.
The cascade (§10.1) now denies unless at least one layer says ALLOW (`cascade_no_allow`): a principal
grant alone no longer carries a call that no policy layer allowed, and a CHALLENGE only adds a step-up
to an ALLOW. Grant facts now also carry the verified
grant's `grantee` / `grantor` (null unless the signature verified), so a composing policy can bind its
other stages to the grant.
`spec/quint/capability_leases.qnt` model-checks the bound (`npm run test:quint`). `opa test policies`
is now 343/343.

## Project layout

```
policies/
  airlock.rego         # the capability policy
  airlock_test.rego    # opa test coverage
  primitives/          # AIRLOCK-WIRE-v2: Reef / Visa / selective-disclosure decisions
public/
  policy.wasm          # compiled policy, fetched and evaluated client-side
  airlock.rego         # source copy, served for the Drop-in Artifacts tab
  _headers             # COOP/COEP/CSP for cross-origin isolation + XSS hardening
src/
  wire/                # the `airlock-protocol/wire` export: codes, CompactReceipt, PEP,
                       # and the v2 primitive contracts (primitives.ts)
  lib/                 # policy types; crypto and ledger delegate to @airlock/tarmac
  hooks/                # usePolicyEvaluator (wasm), useSigningKey (ECDSA keypair)
  components/           # Hero, Scenario/Playground/Drop-in-Artifacts panels,
                        # CodeBlock (hand-rolled syntax highlighter, no dependency)
```

## Packaging

`packaging/` holds the release build. It reads the `v1.0-freeze` tag, not the working tree:

```sh
node packaging/build.mjs --out <dir> --python <python with "build">   # npm tarball, wheel, sdist, server.json
node packaging/smoke.mjs --artifacts <dir> --work <empty dir> --python <python>
```

The Python package is `airlock-wire`, a receipt verifier; `airlock-protocol` on PyPI is an unrelated project.
`.github/workflows/release.yml` publishes only when started by hand and approved. It has published nothing: `@victorydriveventures/airlock-mcp` (`packages/mcp`) is released by hand, and [RELEASES.md](RELEASES.md) shows how to check it.

## License

Copyright 2026
Victory Drive Ventures LLC. Licensed under the Apache License 2.0 — see
[`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE). [`LICENSING.md`](./LICENSING.md) shows what stays free, and what we keep for paid products.

See [`SECURITY.md`](./SECURITY.md) for how to report a vulnerability.

[opa]: https://www.openpolicyagent.org/
[opa-wasm]: https://github.com/open-policy-agent/npm-opa-wasm
