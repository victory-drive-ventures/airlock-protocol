# AirLock plugins

Thin wrappers that connect AirLock to six agent clients. They hold wiring only: every command runs the
entrypoint built from [`packages/mcp`](../packages/mcp), and every decision comes from the compiled
Rego policy.

## Build and install

These source folders are templates. Build the ready-to-load copies first:

```sh
npm install
npm run build:plugins     # writes dist-plugins/
```

Then connect a client with one command. It proves that the gate blocks before it installs anything, and it
never overwrites a file that holds something else:

```sh
node dist-plugins/connect.mjs codex                      # also: copilot, antigravity
node dist-plugins/connect.mjs devin --project <folder>   # also: claude-code, grok-build
```

To give AirLock to someone else, run `npm run build:share` and send them `dist-share/airlock/`. It holds no paths
from this machine, and they run `node connect.mjs <agent>` in it.

Once the npm package is published, `npx @victorydriveventures/airlock-mcp connect <agent>` does the same without a
folder. npx runs from a cache that can be cleared, so it first keeps a copy in `~/.airlock/app` and connects the agent
to that copy. For a one-project client, run it in the project folder.

Or do it by hand:

| Client | Install from the repository root |
|---|---|
| Claude Code | `claude --plugin-dir ./dist-plugins/claude`, or in a session `/plugin marketplace add ./dist-plugins` and `/plugin install airlock@airlock-local` |
| Codex | `codex plugin marketplace add ./dist-plugins`, then `codex plugin add airlock@airlock-local`, then **approve the hooks with `/hooks`** |
| GitHub Copilot CLI | `copilot plugin marketplace add ./dist-plugins`, then `copilot plugin install airlock@airlock-local` |
| Antigravity | `agy plugin install ./dist-plugins/antigravity` |
| Devin CLI | In your project, copy `dist-plugins/devin/hooks.devin.json` to `.devin/hooks.v1.json`, then run `devin mcp add -s project airlock -e AIRLOCK_FAIL_CLOSED=true -- node <this repository>/dist-plugins/devin/scripts/airlock.mjs --stdio` |
| Grok Build CLI (formerly Cursor) | In your project, copy `dist-plugins/cursor/hooks.grok.json` to `.grok/hooks/airlock.json` and `dist-plugins/cursor/mcp.json` to `.cursor/mcp.json`, then **start it once with `grok --trust`** |

Codex skips hooks that nobody has approved, so **until you approve them, nothing is blocked**. The approval covers
the plugin's exact contents: after every update, or if the folder is gone, the hooks fail and calls go through until
you approve again.
Grok Build skips project hooks in a folder that is not trusted. It also runs the hooks in `~/.claude/settings.json`.
`devin plugins install --local ./dist-plugins/devin` creates a symbolic link, so on Windows it fails (os error 1314)
without the right to create one. The project files above do not need it, but cover only that project.
The Devin hooks, the Grok Build files and `claude/settings.snippet.json` contain this machine's absolute path.
After moving the folder, build again or run `connect.mjs` again.

## What was tested

| Client | How it was checked (2026-12-22, Windows 11) | Result |
|---|---|---|
| Claude Code 2.1.356 | Live session with a real model | Blocks, MCP answers, receipts sealed |
| Codex 0.179.0 | Live sessions with a real model, both hooks approved in `/hooks` | Blocks (also after a web search and after a subagent's web search), MCP answers, receipts sealed |
| GitHub Copilot CLI 1.0.129 | Live sessions with a real model; MCP only with a stand-in model, because GitHub blocks third-party MCP servers for the test account, although its MCP setting shows as enabled | Blocks (also after a subagent's web read), MCP answers, receipts sealed |
| Antigravity CLI 1.6.2 | Live session with a real model | Blocks, MCP answers, receipts sealed |
| Devin CLI 3000.18.2 | Live session with a real model, project files | Blocks, MCP answers, receipts sealed. **Plugin install not tested** |
| Grok Build CLI 2.0.25 | Live sessions with a real model, folder trusted with `--trust` | Blocks (also after a web search, after a subagent's web read, and when the hook is broken), MCP answers, receipts sealed |

After installing, ask the agent to read a web page, wait for the result, and then run a shell command. The command must be refused.

## Who enforces the block

**AirLock decides; the client enforces.** A client may let a call through when a hook fails, times out or
is missing. Treat this as a guardrail, not a sandbox.

| Client | Format | How a block is reported | If the hook cannot run |
|---|---|---|---|
| Claude Code | its own | exit 2 | blocked, by `onFailure: "block"` (v2.1.295 or later) |
| Codex | its own | exit 2 | may proceed |
| Copilot CLI | Agent Plugins 1.1 | deny object | blocked on a crash, proceeds on a timeout |
| Antigravity | its own | deny object | proceeds |
| Devin | Agent Plugins 1.1 plus `.devin-plugin/` | exit 2 | proceeds; plugin hooks are best effort |
| Grok Build CLI | its own | exit 2 | blocked, by `failClosed` |

**Agent Plugins 1.1 leaves final enforcement to each client's security settings**, and support differs:

- Under Agent Plugins 1.1 a non-zero exit means "the hook broke", not "deny". Exit 2 does not block there,
  so `--output agent-plugins` denies with exit 0 and `{"decision":"deny","reason":"..."}` instead.
- Codex 0.179.0 rejects a 1.1 manifest. With a 1.0 manifest it loads the MCP server and silently ignores
  the hooks.
- Antigravity 1.6.2 loads Agent Plugins files only behind feature flags.

So Codex and Antigravity get their own formats here. Known gaps: when Codex uses its hosted web search
instead of the `web.run` tool, it calls no hook, so that search does not taint the session.
When an agent sends a web read and a shell command in the same step, the command may be decided first; it was then
written before the agent had read the page (seen in Copilot). Antigravity's browser tools are not classified, so
they are refused. A subagent's web read also locks its parent in Claude Code, Codex, Copilot, Devin and Grok
Build (tested live). Antigravity is covered by unit tests only. **Command-line tools only: desktop apps are not supported.**

## Configure

```powershell
$env:AIRLOCK_FAIL_CLOSED = "true"
```

`true` is the only accepted value. There is no fail-open mode: any other value makes the gate refuse
every call. Leaving it unset behaves the same as `true`.

| Variable | Purpose |
|---|---|
| `AIRLOCK_STATE_DIR` | Receipts, taint records and public keys. Default `~/.airlock` |
| `AIRLOCK_TOOL_MAP` | JSON file that classifies more tools (see below) |
| `AIRLOCK_POLICY_WASM` | Another compiled policy with the entrypoint `airlock/authz/decision` |
| `AIRLOCK_GATE_TIMEOUT_MS` | Deadline for one decision. Default 8000. Keep it below the client's own hook timeout |

## Self-test

This checks AirLock itself, not the client. It sends a blocked synthetic tool call and expects exit code 2:

```powershell
'{"tool_name":"Bash","tool_input":{"command":"echo selftest"},"session_id":"airlock-selftest","_meta":{"airlock":{"taint_lineage":["UNTRUSTED_EXTERNAL"]}}}' | node ./packages/mcp/dist/index.js gate --hook pre-tool-use --fail-closed; if ($LASTEXITCODE -eq 2) { 'PASS: blocked' } else { throw "FAIL: exit $LASTEXITCODE" }
```

[`packages/cli/tests/fail-closed.ps1`](../packages/cli/tests/fail-closed.ps1) runs more cases.
[`scripts/test-runtimes.mjs`](../scripts/test-runtimes.mjs) runs the real CLIs; it needs no account.

## What to expect in use

- **Reading the web locks the shell.** After a web fetch or search, the session is tainted
  `UNTRUSTED_EXTERNAL`, and the policy refuses shell commands and file edits for the rest of that
  session. A person can lift it with
  `node ./packages/mcp/dist/index.js session reset --session <id>`.
- **Unknown tools are refused.** This includes every MCP tool that you have not classified. Add them:

  ```json
  { "mcp__github__get_issue": { "action": "mcp.browser.extract_dom", "taint_lineage": [] } }
  ```

- **Clients without a session id** (MCP 2026-07-28 sends an opaque `requestState` instead) share one
  taint record, because a new `requestState` must not wash taint away. Reset it with
  `session reset --stateless`.
- **Shell output is not inspected.** `curl` in a shell command does not taint the session.

## Devin Cloud

Start `node ./packages/mcp/dist/index.js --http 8931` with `AIRLOCK_HTTP_TOKEN` set to a random value of 32
characters or more, put your own TLS tunnel in front of it, and fill in `devin/mcp.http.json`. The server
listens on 127.0.0.1 only and answers requests without the token with a 401 challenge.

## npm

The packages are **not published yet**, and no plugin here needs them: each built folder carries its own
entrypoint. Publishing waits for `Daybreak — Morning Human Release Gate` (`gate: daybreak`): `npm publish`
refuses unless a person sets the release phrase for that exact version.

After publishing, set `"published": true` in [`src/lib/agents.json`](../src/lib/agents.json) and rebuild the sites:
they then show the `npx` command instead of asking visitors to request a folder. Do not set it before.
