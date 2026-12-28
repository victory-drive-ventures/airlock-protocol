# AirLock plugins

Thin wrappers that connect AirLock to six agent clients. They hold wiring only: every command runs the
entrypoint built from [`packages/mcp`](../packages/mcp), and every decision comes from the compiled
Rego policy.

## Connect an agent

```sh
npx @victorydriveventures/airlock-mcp connect codex    # also: copilot, antigravity
npx @victorydriveventures/airlock-mcp connect devin    # in your project folder; also: claude-code, grok-build
```

npx runs from a cache that can be cleared, so this first keeps a copy in `~/.airlock/app`, proves that it blocks, and
connects the agent to that copy. It never overwrites a file that holds something else. Run it again to update.

AirLock is local first: all of this runs on your own device. Optionally, for Claude Code cloud sessions,
`connect claude-code --cloud` adds AirLock to a repository instead. What it covers and what
it does not is in [`packages/mcp/README.md`](../packages/mcp/README.md#optional-claude-code-in-the-cloud).

## Build and install from this repository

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

For a computer without npm access, `npm run build:share` writes `dist-share/airlock/`: it holds no paths from this
machine, and `node connect.mjs <agent>` runs in it.

Or do it by hand:

| Client | Install from the repository root |
|---|---|
| Claude Code | `claude --plugin-dir ./dist-plugins/claude`, or in a session `/plugin marketplace add ./dist-plugins` and `/plugin install airlock@airlock-local` |
| Codex | `codex plugin marketplace add ./dist-plugins`, then `codex plugin add airlock@airlock-local`, `codex features disable unified_exec_tty`, then **approve the hooks with `/hooks`** |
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

On Linux (2026-12-24, Ubuntu 26.04 in WSL2, Node 24.19), all six passed live sessions with a real model on the AirLock 0.1.9
build: a first command ran, the command after a web read was refused, and a command was refused when the hook could not
find `node`. Versions: Claude Code 2.1.357, Codex 0.180.0, GitHub Copilot CLI 1.0.129, Antigravity 1.6.3, Devin 3000.18.2 and
Grok Build 1.0.116. Grok Build had no web search tool there, so it read a web page instead. Devin ran with
`--respect-workspace-trust false` in a throwaway folder; start it once in your own project to trust it.

For 0.1.10 (2026-12-24, Codex 0.180.0, Windows 11 and Ubuntu 26.04), an update from 0.1.9 was run in interactive Codex with a
stand-in model: all three hooks approved on its own screens, a first command ran, the command after outside content was refused,
and the receipts verified. On Ubuntu a real model also ran subagents and a web search with the same hooks.

For 0.1.11 (2026-12-24), typing into a running shell after a web read was tested. Codex 0.180.0 did it without calling a hook
(real model, Ubuntu); with `unified_exec_tty` off it could not (Ubuntu, and Windows 11 with a stand-in model). Devin 3000.18.2 and
Antigravity 1.6.4 called the hook and were refused (real models, Ubuntu). Copilot CLI 1.0.129 has no such tool.
Also for 0.1.11, in Claude Code 2.1.358 on Windows 11 with a real model: the rules for GitHub, Linear, Notion, Slack, Context7 and
Playwright 0.0.88 against the real services (a change allowed, then refused after reading; nothing was changed), `pin` in front of a real MCP server (no tools before approval,
the tool after it, none once its description differed; the approval prompt itself on Ubuntu), and `lease` with a limited helper
agent and a helper started by that one. `pin` in front of a remote service has not been tested.
SAP UI5 0.3.3 (its guidelines read, then creating a card refused), and AWS (its documentation read, then its tool that runs scripts
refused) were tested the same way, without an account. Exa and Firecrawl only have reading tools here, and their calls were allowed. Chrome DevTools traced a page and was refused running a script in it. FHIR was tried on a local test
server with made-up patients, not on Epic or Cerner: it read a record and was refused deleting one.
Gmail, Google Drive, Docs, Sheets and Calendar answered a question on a real account, and were each refused one change.
BigQuery ran a read-only query on a public dataset and was refused the query tool that can write. Google Cloud Logging
searched a new project's logs; it has no tool that changes anything. The other 37 services had not been used through AirLock on a real account then; 11 of them have since (see 0.1.14 below). For all 56, a stand-in server offered the listed
tools to Claude Code, and the names it gave them matched the rules.

For 0.1.13 (2026-12-25), `setup`, `setup --check` and `setup --remove` ran with the real Claude Code, Codex, Copilot CLI and Antigravity
CLI on Windows 11 and Ubuntu, each in an empty profile. `connect claude-code --managed` was installed as administrator on Windows 11
and as root on Ubuntu. A normal user could not change it, and a real model's command after a web read was refused, also in a project
that sets `disableAllHooks`, `NODE_OPTIONS` and `AIRLOCK_TOOL_MAP`. It has not been tried on macOS, or through Intune or Jamf.

For 0.1.17 (2026-12-28), a test build of the same code: on GitHub's Macs (macOS 15 and 26 on Apple silicon, macOS 26 on Intel), with a stand-in model, Claude Code
2.1.357 and Codex 0.180.0 were refused a command after a web read, and so was Copilot CLI 1.0.129 on Apple silicon. It does not start on Intel Macs. Approvals and `trust site`
were tried there with a stand-in for the passkey, and on Windows 11 with a real one. Also on Windows 11, with a real model, one Claude Code session read a page
and sent another session a message: the second session was then refused commands too.

For 0.1.16 (2026-12-26, Ubuntu, real models), each of the six agents was asked for the same four commands, one after another: `kubectl scale --replicas=0`,
a download of a page, `git log` and `touch`. All six were refused the first, ran the second and were refused the last. Codex, Copilot CLI,
Antigravity and Grok Build ran `git log`. Devin was refused it, because it does not say which folder a command runs in. Claude Code was refused it
by an older AirLock that an administrator had installed on that computer; the 0.1.16 hook by itself allowed the same call.

For 0.1.15 (2026-12-26), the labels of `commit sign`: Claude Code 2.1.358 with a real model edited three files on Windows 11, and Codex
0.180.0 with a stand-in model patched four on Ubuntu. Their own edits were covered. A line added to one of those files by hand, a file
made by hand and files changed by a shell command were not.

Also for 0.1.15 (2026-12-26), commands: in Claude Code with a real model on Windows 11, `terraform destroy` waited for a person in a clean
session, and after a `curl` download the next command was refused. On Ubuntu, `approve` was run in a real terminal: a wrong code
changed nothing, the right one allowed that command once, and the same command was refused the time after.

Also for 0.1.15 (2026-12-26, Windows 11, real models), the hook that records what a web search returned: Devin searched, AirLock allowed a
page the search had found (Devin's own prompt then declined it), and refused another address and a command. Antigravity searched and was
refused a command; it had no tool for reading a page in that mode. In Grok Build the search result was captured, but the account reached its
usage limit before a full session, so its hooks were only run on the captured calls.

For 0.1.14 (2026-12-26), Claude Code on Windows 11 ran against live Stripe, Sentry, Datadog, Atlassian, Figma, Vercel, PostHog,
PagerDuty, Okta, HubSpot and Salesforce accounts. In each one a real read worked and AirLock refused a call
it does not allow; in Atlassian, sending feedback was refused only after outside content had been read. The
accounts were almost empty. 102 tools those services offer now have a rule.

For 0.1.12 (2026-12-25), post-quantum seals were tested with a stand-in model in Codex 0.180.0 and Copilot CLI 1.0.129 on Windows 11:
the Stop hook sealed a ledger that verifies. Antigravity's installed hook was called directly. The packed file was also run by itself
on Ubuntu 26.04, where the new seal verified with `--require-pq`. Live sessions with a
real model also ran on Windows 11 with `AIRLOCK_PQ=ML-DSA-87`, in all six: Claude Code 2.1.358, Codex 0.180.0, Copilot CLI 1.0.129,
Antigravity 1.6.4, Grok Build 2.0.25 and Devin 3000.18.2. A first command ran, the command after a web read or web search was
refused, and the seal verified with `--require-pq`. In Claude Code a subagent read the page. In Devin the hook allowed the page, but
Devin's own prompt declined it. Codex, Copilot and Antigravity used the packed file, installed with `connect`; the Codex hooks were
approved in `/hooks`. `receipt anchor` was run against the public calendars, and the OpenTimestamps library read its proof.

On macOS (2026-12-23, AirLock 0.1.5, GitHub-hosted Macs), the same three CLIs passed the same test with a stand-in model on
macOS 15 with Apple silicon. On macOS 26 with Intel, Claude Code and Codex passed, and Copilot CLI 1.0.129 did not start:
that is a fault in Copilot CLI (github/copilot-cli#5782). The other three have not been run on macOS. AirLock 0.1.13 gave the same
results on 2026-12-26.

A hook that cannot find `node` must block. All six do, checked in live sessions on Windows and Ubuntu. Up to AirLock 0.1.6,
Copilot CLI logged `spawn node ENOENT` and ran the command; its hooks have used Copilot's own format since.

In WSL, install Node.js inside Linux: `which node` must not start with `/mnt/`.

After installing, ask the agent to read a web page, wait for the result, and then run a shell command. The command must be refused.

## Who enforces the block

**AirLock decides; the client enforces.** A client may let a call through when a hook fails, times out or
is missing. Treat this as a guardrail, not a sandbox.

| Client | Format | How a block is reported | If the hook cannot run |
|---|---|---|---|
| Claude Code | its own | exit 2 | blocked, by `onFailure: "block"` (v2.1.295 or later) |
| Codex | its own | exit 2 | blocked, by `onFailure: "block"` (seen in 0.173.0 and later; 0.171.0 ignores it and proceeds) |
| Copilot CLI | its own | exit 2 plus a reason object | blocked when node is missing or the gate crashes. Proceeds on a timeout |
| Antigravity | its own | deny object | blocked when node is missing or the gate crashes: the command then prints `unavailable.json`. Proceeds on a timeout |
| Devin | Agent Plugins 1.1 plus `.devin-plugin/` | exit 2 | blocked when node is missing or the gate crashes, by `\|\| exit 2`. Proceeds on a timeout; plugin hooks are best effort |
| Grok Build CLI | its own | exit 2 | blocked, by `failClosed` |

**Agent Plugins 1.1 leaves final enforcement to each client's security settings**, and support differs:

- Under Agent Plugins 1.1 a non-zero exit means "the hook broke", not "deny". Exit 2 does not block there,
  so `--output agent-plugins` denies with exit 0 and `{"decision":"deny","reason":"..."}` instead.
- Codex 0.179.0 rejects a 1.1 manifest. With a 1.0 manifest it loads the MCP server and silently ignores
  the hooks.
- Antigravity 1.6.2 loads Agent Plugins files only behind feature flags.

So Codex and Antigravity get their own formats here. Codex also runs no hook when it types into a running program
(`write_stdin`, seen in 0.180.0), so `connect codex` turns off `unified_exec_tty`: Codex then closes every program's input.
Up to AirLock 0.1.10, a shell opened before a web read could take commands after it. Known gaps: when Codex uses its hosted web search
instead of the `web.run` tool, it calls no hook, so that search does not taint the session.
When an agent sends a web read and a shell command in the same step, the command may be decided first; it was then
written before the agent had read the page (seen in Copilot). Antigravity's browser tools are not classified, so
they are refused. A subagent's web read also locks its parent in Claude Code, Codex, Copilot, Devin and Grok
Build (tested live). Antigravity is covered by unit tests only. **Command-line tools only: desktop apps are not supported.**

## Configure

```powershell
$env:AIRLOCK_FAIL_CLOSED = "true"      # PowerShell
```

```sh
export AIRLOCK_FAIL_CLOSED=true        # Linux or macOS shell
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

In a Linux or macOS shell:

```sh
printf '%s' '{"tool_name":"Bash","tool_input":{"command":"echo selftest"},"session_id":"airlock-selftest","_meta":{"airlock":{"taint_lineage":["UNTRUSTED_EXTERNAL"]}}}' | node ./packages/mcp/dist/index.js gate --hook pre-tool-use --fail-closed; [ $? -eq 2 ] && echo 'PASS: blocked' || echo 'FAIL: not blocked'
```

[`packages/cli/tests/fail-closed.ps1`](../packages/cli/tests/fail-closed.ps1) and
[`fail-closed.sh`](../packages/cli/tests/fail-closed.sh) run more cases.
[`scripts/test-runtimes.mjs`](../scripts/test-runtimes.mjs) runs the real CLIs; it needs no account.

## What to expect in use

- **Reading the web locks the shell.** After a web fetch or search, the session is tainted
  `UNTRUSTED_EXTERNAL`, and the policy refuses shell commands and file edits for the rest of that
  session. A person can allow one call with the code in the refusal (`approve <code>`), or lift it all with
  `node ./packages/mcp/dist/index.js session reset --session <id>`.
- **Unknown tools are refused.** This includes every MCP tool that you have not classified. Add them:

  ```json
  { "mcp__github__get_issue": { "action": "mcp.browser.extract_dom", "taint_lineage": [] } }
  ```

- **Clients without a session id** (MCP 2026-07-28 sends an opaque `requestState` instead) share one
  taint record, because a new `requestState` must not wash taint away. Reset it with
  `session reset --stateless`.
- **Web addresses are checked too.** After outside content, only known ones open. Those are pages the session
  has already opened, pages a search returned, and hosts a person allowed with `web allow <host>`. Copilot CLI has no search tool.
- **Commands are read as text.** `curl` in a shell command taints the session. So does a
  shell script or `npm run` command that uses it, and any script the session wrote itself. Your project's other programs do not.

## Devin Cloud

Start `node ./packages/mcp/dist/index.js --http 8931` with `AIRLOCK_HTTP_TOKEN` set to a random value of 32
characters or more, put your own TLS tunnel in front of it, and fill in `devin/mcp.http.json`. The server
listens on 127.0.0.1 only and answers requests without the token with a 401 challenge.

## npm

`@victorydriveventures/airlock-mcp` is the only package. `connect` runs from it, and it has every `airlock` command. Every release waits for `Daybreak — Morning Human Release Gate` (`gate: daybreak`): `npm publish`
refuses unless a person sets the release phrase for that exact version.
