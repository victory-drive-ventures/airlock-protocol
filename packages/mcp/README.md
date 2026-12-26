# @victorydriveventures/airlock-mcp

MCP server for the AirLock policy, for protocol revision 2026-07-28 and older stdio clients.

Patent pending. Licensed under Apache-2.0. Documentation: <https://victorydriveventures.com/airlock/>

## Connect your agent

```sh
npx @victorydriveventures/airlock-mcp connect codex          # also: copilot, antigravity
npx @victorydriveventures/airlock-mcp connect claude-code    # in your project folder; also: devin, grok-build
```

This keeps a copy of AirLock in `~/.airlock/app`, proves that it refuses an unsafe command, and then connects the
agent to that copy. **Keep that folder**: in some agents, a hook whose file is missing lets calls through. Run the same
command again to update. Start Grok Build once with `grok --trust`.

In Codex, type `/hooks`, approve both AirLock hooks, and check that both are **enabled**, **again after every update**.
Codex ties the approval to the plugin's contents, and a hook can be trusted and still be switched off:

- `PreToolUse` blocks unsafe calls. Without it, Codex runs without AirLock.
- `Stop` seals the receipts. Without it, calls are still blocked, but their receipts stay unsealed.

`connect codex` warns you when either hook is switched off. It cannot tell whether you have approved them.

To check it, ask the agent to search the web, wait for the result, and then run a shell command. The command must be refused. AirLock is a
guardrail, not a sandbox: the agent's own client enforces the block. Command-line agents only.

## MCP server

```sh
airlock-mcp --stdio
airlock-mcp --http 8931    # 127.0.0.1 only; needs AIRLOCK_HTTP_TOKEN (32+ characters)
```

| Tool | Does |
|---|---|
| `airlock_check` | Evaluates one tool call and returns the decision with a signed receipt. It blocks nothing |
| `airlock_ledger_verify` | Recomputes the receipt chain and checks every seal |

A refusal is the JSON-RPC error `-32001` of AIRLOCK-WIRE-v1. Over HTTP, a request without the token gets a
`401` challenge. This server verifies no step-up proofs, so a challenged call stays refused.

The same file also runs `gate`, `receipt` and `session` from [`@victorydriveventures/airlock-cli`](../cli), so a plugin needs one
entrypoint.
