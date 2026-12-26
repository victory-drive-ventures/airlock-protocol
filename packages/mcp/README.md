# @victorydriveventures/airlock-mcp

MCP server for the AirLock policy, for protocol revision 2026-07-28 and older stdio clients.

Patent pending. Licensed under Apache-2.0. Documentation: <https://victorydriveventures.com/airlock/>

## Connect your agent

AirLock is local first: it runs on your own device, with no AirLock account and no server.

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

## AirReceipts: see what your agents did

```sh
npx @victorydriveventures/airlock-mcp receipts
```

Opens a page in your browser that shows what your agents did, what was blocked and why, and whether the record was
changed. The page is a snapshot saved in `~/.airlock/view`. It stays on your computer: its own content policy blocks
every network request.

- `--watch` keeps the page up to date until you press Ctrl+C.
- `--daily` shows the last 24 hours, and opens nothing when there was no activity.
  In 0.1.4 this was `--daybreak`, which still works.
- `--no-open` only writes the file.

### Every morning, by itself

```sh
npx @victorydriveventures/airlock-mcp receipts --every-morning          # at 08:00
npx @victorydriveventures/airlock-mcp receipts --every-morning 07:30    # at another time
npx @victorydriveventures/airlock-mcp receipts --every-morning off
```

This asks your computer's own scheduler (Task Scheduler, launchd or a systemd user timer) to run `--daily`. It needs no
administrator, no account and no server, and nothing is scheduled until you run it. If the computer was off or asleep, the
summary opens once when you are back. It uses a copy in `~/.airlock/app/receipts`; `connect` keeps that current. If you
remove or move Node.js, run the command again.

Tested on Windows 11, and on Ubuntu 26.04 up to starting the browser. The macOS schedule has not been tried on a real Mac yet.

Receipts name the agent, the tool and the decision, not the command, its contents or the person. Receipts made before
0.1.4 do not name the agent. The name comes from the hook that `connect` installed. The page cannot tell that the whole folder was replaced unless you paste a fingerprint you saved somewhere else.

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

## Optional: Claude Code in the cloud

AirLock is local first: everything above runs on your own device, and nothing here is needed for that. This is only for people
who also use Claude Code's cloud sessions.

A cloud session gets nothing but its clone of your repository, so AirLock has to be in there. In the repository's top folder:

```sh
npx @victorydriveventures/airlock-mcp connect claude-code --cloud
```

This puts AirLock in `.claude/airlock` and adds its hooks to `.claude/settings.json`, keeping your other settings and
hooks. Commit both and push. Run it again to update.

- **Covered:** cloud sessions that start with this one repository. AirLock then runs inside that session, on Anthropic's
  computer, not on your device. It uses no server of ours in either case.
- **Not covered:** Claude in Slack, cloud threads in Claude Code Projects, and sessions with several repositories. They do not run a
  repository's hooks.
- **Receipts do not last:** they stay on the cloud computer and are lost when it is discarded.
- **It applies to everyone** who opens the repository in Claude Code, also on their own computer. Without Node.js 20.19 or
  later there, every tool call is refused.
- An agent that may edit files can also edit these. Review changes to `.claude/` like any other code.
