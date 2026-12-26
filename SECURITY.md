# Security Policy

AirLock Protocol is a client-side demonstration of policy-as-code capability
authorization. It has no server, no database, and no user accounts — the
realistic attack surface is the static site itself (the shipped JS/WASM/CSS)
and the Rego policy's logic.

## Reporting a vulnerability

If you find a security issue — a policy logic flaw that lets a request bypass
an intended deny, a way to forge a valid-looking signature, a way to make the
UI misrepresent a decision, or a supply-chain issue in a dependency — please
open an issue describing it. There is no bug bounty; this is a demonstration
project, not a production security boundary for anyone's real traffic.

## Scope and known trust boundaries

These are intentional, documented limitations, not bugs:

- `attestation_scheme` in the policy is trusted as an already-verified claim.
  Rego does not itself validate the underlying SD-JWT+DPoP or zero-knowledge
  proof — see the README's Security Model section.
- The signing key is generated fresh per browser session and lives only in
  that tab's memory. It is not a long-term identity key, and losing the tab
  means losing the ability to re-sign (though previously downloaded receipts
  remain verifiable against the public key bundled with them).
- This project does not process, store, or transmit real user data of any
  kind — all scenario inputs are synthetic.
