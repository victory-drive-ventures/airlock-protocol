# The airlock commands

These ship in [`@victorydriveventures/airlock-mcp`](../mcp). Run them with `npx @victorydriveventures/airlock-mcp <command>`,
for example `npx @victorydriveventures/airlock-mcp receipt verify --ledger opfs`. Below, `airlock` stands for that.

Fail-closed policy gate and receipt sealing for AI agent tool calls. Local only: no network, no model.

Patent pending. Licensed under Apache-2.0. Documentation: <https://victorydriveventures.com/airlock/>

```sh
airlock gate --hook pre-tool-use --fail-closed    # hook payload on stdin
airlock observe --hook post-tool-use              # after a tool: was it checked?
airlock receipt seal --ledger opfs                # prints the ledger hash
airlock receipt verify --ledger opfs
airlock receipt backup (--folder <path> | --off)
airlock receipt replay <number | hash>            # decide a past call again
airlock policy check [--json]                     # the policy on a fixed set of inputs
airlock commit sign --base <branch>               # a signed summary for one Git commit
airlock commit verify --base <rev> --allowed-signers <file>
airlock service (list | add <name> | remove <name>)
airlock lease (list | limit <helper type> --can read,web,change,agents | unlimit <helper type> | verify <hash>)
airlock pin (run <name> -- <server command> | show <name> [tool] | approve <name>)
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

### The context record

Receipt v1 has no room for these facts, so the gate writes them beside it. In the ledger they are `unmapped.context`:

| Field | What it is |
|---|---|
| `receipt_sha256` | SHA-256 of the canonical receipt it belongs to |
| `policy_sha256` | SHA-256 of the policy file that decided, or `null` when none did |
| `policy_check_sha256` | Hash of the `airlock policy check` result for that policy; absent when you use a policy of your own |
| `tool_map` | `builtin_sha256` for AirLock's own tool classification, `operator_sha256` for the bytes of your `--map` file, or `null` without one |
| `action` | HMAC-SHA256 of the exact call: the RFC 8785 form of `{"args":...,"tool":...,"v":1}`. `kid` names the key |
| `agent` | `main` for the lead agent, a short hash for each subagent, or `null` when the app does not say |
| `app` | The `mode` (permission mode) and `model` the app reported, or `null` |
| `call` | A hash of the app's own id for the call, where `observe` also runs; otherwise `null` |
| `outcome` | `ran` or `failed`, with milliseconds, as known when sealed. `finished` from Codex, which does not say if a command failed. `null` when no result was seen |

An ALLOW is AirLock's answer, not proof that the tool ran: the person may still decline it in the app. With no `outcome`, it was declined, stopped partway or still running.
It never holds what a tool returned.

The arguments themselves are not stored. The key is `action-keys/<kid>.key` in `AIRLOCK_STATE_DIR`. Keep it private: with it,
short arguments can be guessed. To prove what a call was, show the call and the key to someone you trust.

`agent`, `app` and `outcome` are what the app reported; nothing proves them. Claude Code, Codex, Copilot, Grok Build and Antigravity mark their
subagents. For Devin it is `null` unless its payload has an `agent_id`. Only agents that made a checked call appear, so a count
is "agents seen", not "agents started". A failed check (`airlock.gate.error`) and receipts from older versions have no context record.

`requestState` is treated as opaque and attacker-controlled: it is never parsed or stored. A caller can add
restrictive taint labels in `_meta.airlock.taint_lineage`. It cannot claim `INTERNAL_VERIFIED`,
`PRINCIPAL_SIGNED` or an attestation.

## `observe`

Runs after a tool, with the app's post-tool payload on stdin. It notes whether the tool ran or failed, for the receipt's `outcome`,
and compares its `tool_use_id` with the calls the gate decided.
The Claude Code and Codex plugins set it up. It adds a receipt when a tool ran but should not have:

| `action` | Meaning |
|---|---|
| `airlock.receipt.missing` | The gate has no record of the call |
| `airlock.refusal.ignored` | The gate refused the call, and it ran anyway |

These receipts have the status `CHALLENGE_REQUIRED`, because a person should look; nothing was blocked. Their context record
has no policy or tool map, because no policy decided. The app also shows a warning. Exit 0 means it looked, 1 that it could not.

It finds a gate that was skipped, not a computer where every AirLock hook is off: then nothing runs to notice. An ALLOW with
no later event proves nothing either, because the person may have declined the call. AirLock keeps small marker files for each
call for 7 days, so a call that takes longer is reported as missing. So is a call that was running during an AirLock update.

## `receipt seal`

Adds every waiting decision to the hash-chained ledger, signs the new head with ECDSA P-256 and prints the
head hash. Exit 1 means nothing was sealed, for example because the ledger was changed.

### What a receipt proves

- Node has no Origin Private File System. `--ledger opfs` uses the browser ledger's code and record format
  over ordinary files in `AIRLOCK_STATE_DIR`.
- Each seal uses a new non-extractable key that ends with the process. Only the public key is kept.
- Changing a sealed entry, or its context record, breaks verification. Someone who controls the same OS account can still delete
  waiting receipts, or replace the whole folder, ledger and keys together. To detect that, keep the printed
  hash somewhere that account cannot write, or let `receipt backup` do it.

## `receipt backup`

`--folder <path>` saves the ledger's fingerprint in that folder after every seal: one line with the time, the number of
receipts and the hash, and nothing about what your agents did. Before each save it checks that the ledger still contains
the last saved fingerprint. If not, it saves nothing more, writes a notice in the folder, and the receipts page shows it.
After you have looked, running the command again starts a new file and keeps the old one.

A problem with the folder never stops a seal. AirLock sends nothing: if the folder is synced, your sync app does that.

**The folder decides what this is worth.** Someone who controls your account can edit a plain local folder too, or switch the
backup off. Use one that keeps old versions or that someone else controls, and look now and then that new lines still arrive.

## `receipt replay` and `policy check`

`receipt replay` decides a past call again with the policy and tool map that decided it. Exit 0 means the same result, 3 that it
cannot tell. `policy check` runs the policy on a fixed set of 86,400 inputs. See
[Why was this allowed or refused?](../mcp/README.md#why-was-this-allowed-or-refused).

## `service`, `lease` and `pin`

- `service` adds or removes AirLock's rules for a [connected service](../mcp/README.md#connected-services).
- `lease` gives one type of helper agent less than the agent that starts it, in
  [Claude Code only](../mcp/README.md#limit-helper-agents-claude-code).
- `pin` holds back an MCP server's tools until you have
  [approved what it says about them](../mcp/README.md#pin-what-a-server-says-about-its-tools).

## `commit`

`commit sign` signs a short summary of your receipts for one Git commit, with your own SSH key. `commit verify` checks it, for
example in CI. Both, the GitHub workflow and what the summary cannot prove are described in the
[airlock-mcp README](../mcp/README.md#check-the-record-before-a-merge).
