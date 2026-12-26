# @victorydriveventures/airlock-cli

Fail-closed policy gate and receipt sealing for AI agent tool calls. Local only: no network, no model.

Patent pending. Licensed under Apache-2.0. Documentation: <https://victorydriveventures.com/airlock/>

```sh
airlock gate --hook pre-tool-use --fail-closed    # hook payload on stdin
airlock receipt seal --ledger opfs                # prints the ledger hash
airlock receipt verify --ledger opfs
airlock session reset (--session <id> | --stateless)
```

## `gate`

Reads `{ "tool_name", "tool_input", "session_id" and/or "requestState" }`.

| Exit | Meaning |
|---|---|
| 0 | ALLOW. Nothing is printed |
| 2 | DENY, step-up required, malformed input, policy error, timeout, or the receipt could not be written. stderr has `airlock [<rule id>] <status>: <reason>` |

`--output agent-plugins` is for Agent Plugins 1.1 clients, which treat a non-zero exit as a broken hook
and may continue. There, a block is exit 0 with `{"decision":"deny","reason":"..."}` on stdout.

`--output copilot` is for Copilot CLI's own hooks: a block is still exit 2, and the reason is also printed as JSON, because
Copilot shows the agent no other text.

`--agent <name>` puts the agent's name in the receipt: `cli-gate@codex:...` in `scenario_id`, and `actor.app_name` in
the ledger's OCSF envelope. The plugins set it. It says which agent's hook ran the gate; nothing proves it.

`requestState` is treated as opaque and attacker-controlled: it is never parsed or stored. A caller can add
restrictive taint labels in `_meta.airlock.taint_lineage`. It cannot claim `INTERNAL_VERIFIED`,
`PRINCIPAL_SIGNED` or an attestation.

## `receipt seal`

Adds every waiting decision to the hash-chained ledger, signs the new head with ECDSA P-256 and prints the
head hash. Exit 1 means nothing was sealed, for example because the ledger was changed.

### What a receipt proves

- Node has no Origin Private File System. `--ledger opfs` uses the browser ledger's code and record format
  over ordinary files in `AIRLOCK_STATE_DIR`.
- Each seal uses a new non-extractable key that ends with the process. Only the public key is kept.
- Changing a sealed entry breaks verification. Someone who controls the same OS account can still delete
  waiting receipts, or replace the whole folder, ledger and keys together. To detect that, keep the printed
  hash somewhere that account cannot write.
