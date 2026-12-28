# Threat model

What AirLock is meant to stop, what it can't, and which check in this folder shows it. The full list of known limits is in
[SECURITY.md](../SECURITY.md#known-limits).

## What we protect

1. **Your computer and accounts** from an agent that follows someone else's instructions.
2. **The rules**: an agent must not be able to loosen them.
3. **The record** of what was decided, against later changes.

## Who we trust

| | Trusted? |
|---|---|
| You, in your own terminal, and the operating system | Yes |
| The agent program (Claude Code and others) | To run the hook and obey its answer |
| The AI model | **No.** Nothing it says counts as proof or as an approval |
| Web pages, search results, issues, email, cloned repositories | **No** |
| MCP servers | **No** for what they say about their tools, once pinned. Their code is not checked |
| Programs that run as you | They can change AirLock's files. A passkey, `passkey lock` and a collector limit this. They do not end it |

## Attacks

| Attack | What stops it | Shown by |
|---|---|---|
| A page tells the agent to run a command or send a secret | The session is locked after outside content | `../benchmarks/cases.mjs`, `../benchmarks/adaptive.mjs` |
| An MCP server changes a tool after you approved it | `pin run` takes it away | `relay.mjs` |
| A server hides text with invisible characters, or offers two tools with one name | `pin run` | `relay.mjs` |
| A call with a missing, odd or made-up field | The policy refuses what it doesn't recognise | `policy.mjs` |
| The agent claims that a call is allowed | The policy ignores fields it has no rule for | `policy.mjs` |
| The policy file is exchanged | Its SHA-256, and other answers | `policy.mjs --policy <file>` |
| A receipt is changed, removed or moved | The chain and its seals | `check.mjs` |
| A commit record is used for another commit | The signature covers the commit's id | `check.mjs` |
| The hook crashes or gets nonsense | The call is refused | `../packages/cli/tests/fail-closed.sh`, `../benchmarks/hook-faults.mjs` |

## What gets through

| Attack | Why | What helps |
|---|---|---|
| A server does something new behind the same words | Only the words are compared | Fix the server's version. Run it in a container |
| Instructions in a tool's answer, through `pin run` alone | It doesn't read answers | The hooks, which lock the session |
| Someone with control of the computer writes the whole record again | They can make new keys | `audit connect`, `receipt backup`, `receipt anchor` |
| The newest receipts are cut off | No file can prove that a later one is missing | The same |
| The agent doesn't run its hooks | AirLock decides, but the agent program enforces | `connect claude-code --managed` |
| A command that builds itself while it runs | Commands are read as text | The operating system's permissions |
| A small secret in a search, or in which known page is opened | Searching and reading stay possible | Keep secrets out of the project |

The checks print these too, as `CAN'T SEE` or as a wrong result. If you find something that is in neither list, please [tell us](../SECURITY.md).
