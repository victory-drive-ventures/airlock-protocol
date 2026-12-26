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

In Codex, type `/hooks`, approve all three AirLock hooks, and check that they are **enabled**, **again after every update**.
Codex ties the approval to the plugin's contents, and a hook can be trusted and still be switched off:

- `PreToolUse` blocks unsafe calls. Without it, Codex runs without AirLock.
- `PostToolUse` reports a tool that ran without being checked. Without it, nothing notices.
- `Stop` seals the receipts. Without it, calls are still blocked, but their receipts stay unsealed.

Right after an update, `/hooks` can still list the old hooks. If you see fewer than three, close Codex and start it again.

If an update says that Codex is still using AirLock, close Codex, run `codex app-server daemon stop`, and connect again. Codex
keeps running in the background after you close it, and this also stops any work it is still doing there.

`connect codex` warns you when one of them is switched off. It cannot tell whether you have approved them.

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

### Save fingerprints automatically

```sh
npx @victorydriveventures/airlock-mcp receipt backup --folder "<a folder that keeps old versions>"
npx @victorydriveventures/airlock-mcp receipt backup --off
```

After each sealed turn this saves one line to that folder: the time, the number of receipts and a hash. It first checks that
your receipts still contain the last saved fingerprint, and warns you on the receipts page if they do not. AirLock itself
sends nothing. A plain folder on the same computer adds little, because the same account can change it.

## Check the record before a merge

`commit sign` seals your receipts and signs a short summary of them for one Git commit, with your own SSH key. `commit verify`
checks that summary, for example in CI. AirLock keeps no signing key and sends nothing. It uses
the SSH key Git signs with (`gpg.format ssh` and `user.signingkey`), or `--key <file>`.

```sh
npx @victorydriveventures/airlock-mcp commit sign --base main                   # after your last commit
git push origin HEAD refs/notes/airlock/<commit>  # `commit sign` prints this line
```

The summary is a Git note. It has the commit, the time span, how many tool calls were checked, refused, sent for approval or ran
unchecked, the names of the agents, the hashes of the policies, and the ledger's length and hash. It covers **everything AirLock
recorded on your computer in that time, in every project**, and anyone who can read the repository can read it. The time span
starts a day before the work did, and `verify` works that out again from the commits.

`commit verify` exits 1 when:

- the commit has no summary, or the summary was signed for another commit, edited, or signed with a key that is not listed;
- it does not go back far enough to cover the commits since `--base`;
- a tool ran without being checked, or although AirLock had refused it;
- `--policy <sha256>` is given and another policy decided a call. A passing run prints the hashes it saw.

Refused calls do not fail it: a refusal is AirLock working.

### On GitHub

List the keys you accept in `.github/airlock-signers` on your default branch, one per line, in OpenSSH's allowed signers format:

```text
ana@example.com namespaces="airlock-commit" ssh-ed25519 AAAA...
```

Then add `.github/workflows/airlock.yml`:

```yaml
name: airlock
on: pull_request_target
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - env:
          HEAD: ${{ github.event.pull_request.head.sha }}
          BASE: ${{ github.event.pull_request.base.sha }}
        run: |
          git fetch origin "$HEAD"
          git fetch origin "+refs/notes/airlock/$HEAD:refs/notes/airlock/$HEAD" || true
          npx -y @victorydriveventures/airlock-mcp@0.1.10 commit verify --commit "$HEAD" --base "$BASE" --allowed-signers .github/airlock-signers
```

`pull_request_target` takes this file and the signers list from your default branch, so a pull request cannot change its own check.
Keep it that way: never check out or run the pull request's code in this job. To block merges, make the check required in the
branch's rules. Every new commit, also after a rebase, needs a new `commit sign`. Pull requests from forks have no summary in your
repository, so they fail. The commands were tested on Windows and Ubuntu; the workflow has not been run on GitHub yet.

### What it proves

It proves that someone with a listed key signed this summary for this commit. It is that person's statement, not proof of which
lines an agent wrote:

- Work done while AirLock was off, or on another computer, is not in it. "No agent activity" can mean either.
- Only Claude Code and Codex report tools that ran unchecked. For other agents that count stays 0.
- An agent that can use your SSH key can sign too. A hardware key that needs a touch (`ed25519-sk` or `ecdsa-sk`) prevents that.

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

The same file also runs the `gate`, `receipt`, `commit` and `session` commands, so a plugin needs one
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
