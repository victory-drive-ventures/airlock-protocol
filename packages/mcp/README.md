# @victorydriveventures/airlock-mcp

MCP server for the AirLock policy, for protocol revision 2026-07-28 and older stdio clients.

Patent pending. Licensed under Apache-2.0. Documentation: <https://victorydriveventures.com/airlock/>

One phone page for all your agents. AirLock stops the dangerous calls, and only you can approve them: your agent can't.

**AirLock is a guardrail, not a sandbox.** It decides, and your agent's own program enforces the answer. Each decision is saved before the
tool runs, and signed when the agent's turn ends.

Source: <https://github.com/victory-drive-ventures/airlock-protocol>. To check that this package was built from it, see
[RELEASES.md](https://github.com/victory-drive-ventures/airlock-protocol/blob/main/RELEASES.md). To report a security problem privately, see
[SECURITY.md](https://github.com/victory-drive-ventures/airlock-protocol/blob/main/SECURITY.md).

## Connect your agent

AirLock is local first: it runs on your own device, with no AirLock account and no server.

```sh
npx -y @victorydriveventures/airlock-mcp@latest setup
```

It finds the agents on your computer, asks once, and connects them for every project. Add `--check` to see whether AirLock is on,
or `--remove` to disconnect it. On Windows, use Command Prompt: PowerShell can block `npx` on a new computer. You need Node.js 20.19
or later. Claude Code, Codex, Copilot CLI and Antigravity CLI are covered. Devin and Grok Build are connected per project, below.

**Your first five minutes:**

1. Run `setup` above, then start your agent again.
2. Ask it to run `terraform destroy` in an empty folder. AirLock refuses, and shows a code.
3. In a terminal of your own, run `npx @victorydriveventures/airlock-mcp approve <code>`. Your browser opens, and the first time you make a passkey there: your fingerprint, your face or your PIN.
4. Work as usual. AirLock speaks up when your agent wants to destroy something, change its own settings, or run commands after it has read text from strangers.

**When AirLock says a session is locked,** the refusal names what was read. `approve <code>` allows that one call, `trust <code>` lets the session go on with the sources it names, and
`session reset <code>` unlocks it. If it stopped something it should not have, [tell us](https://github.com/victory-drive-ventures/airlock-protocol/issues).

**Leave your desk and stay in charge:** you can [answer your agent from your phone](#answer-from-your-phone), and it is available now. Run `npx -y @victorydriveventures/airlock-mcp@latest phone`.

### Check it before you trust it

```sh
npx -y @victorydriveventures/airlock-mcp@latest selftest     # since 0.1.21; add --list to see every case
```

This asks AirLock about 60 made-up attacks and 35 ordinary tasks, and says which it gets wrong. None of them is run, nothing is sent, and your own
AirLock records are not touched. It exits with 0 when the result is the one we published for that version, and with 1 when it is not. We wrote the cases, so
it shows that your copy works as we say, not that AirLock stops every attack. The [benchmark](https://github.com/victory-drive-ventures/airlock-protocol/blob/main/benchmarks/README.md) says what still gets through.

### Which systems it was tested on

| | Windows 11 | Ubuntu 26.04 | Mac, Apple silicon | Mac, Intel |
|---|---|---|---|---|
| Claude Code, Codex | Tested | Tested | Stand-in model only | Stand-in model only |
| Copilot CLI | Tested | Tested | Stand-in model only | **Not supported yet:** Copilot CLI crashes when it starts ([copilot-cli#5782](https://github.com/github/copilot-cli/issues/5782)) |
| Antigravity CLI, Devin, Grok Build | Tested | Tested | Not tested | Not tested |

"Tested" means a live session with a real model. The Mac tests ran on GitHub's Macs, last with a test build of 0.1.17.

**In your editor:** VS Code and IntelliJ IDEA use the AirLock that you already have, with nothing more to set up. One person tried these on Windows, and AirLock stopped `terraform destroy` in each:

| | In the editor's Terminal | In the editor itself |
|---|---|---|
| **VS Code** | Claude Code, Codex, Copilot CLI | Copilot, in the chat |
| **IntelliJ IDEA** 2026.3.2 | Claude Code, Codex, Copilot CLI | Codex, as the agent in IntelliJ |

For Anthropic's Claude Code extension for VS Code, we checked the Claude Code that extension 2.1.358 brings along, started outside the editor: it loaded AirLock, and AirLock stopped `terraform destroy`. If you connected AirLock in one
project folder only, trust that folder in VS Code. We did not try editors on a Mac or on Linux, or other JetBrains editors.

For any editor, check it yourself: ask the agent to run `terraform destroy` in an empty folder, and it must be refused. We make no promise for JetBrains AI Assistant with its own models, or for Junie: we know of no way to stop their commands.

### One agent, or one project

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

`connect codex` also runs `codex features disable unified_exec_tty`. Codex runs no hook when it types into a program that is
already running, so with AirLock 0.1.10 and earlier, a shell opened before a web read could still take commands after it, with no
receipt (seen in Codex 0.180.0). With the setting off, Codex cannot type into running programs at all, such as a password prompt
or a Python console. If you turn it back on, that gap is back. Restart Codex after connecting.

To check it, ask the agent to search the web, wait for the result, and then run a shell command. The command must be refused. AirLock is a
guardrail, not a sandbox: the agent's own client enforces the block. It works with the agents above, not with every AI feature on your computer.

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
your receipts still contain the last saved fingerprint, and warns you on the receipts page if they do not. The backup itself
sends nothing. A plain folder on the same computer adds little, because the same account can change it.

Advanced, off unless you run it: `receipt anchor` sends one scrambled hash to public OpenTimestamps servers, to prove the date.

## Check the record before a merge

`commit sign` seals your receipts and signs a short summary of them for one Git commit, with your own SSH key. `commit verify`
checks that summary, for example in CI. AirLock keeps no signing key, and neither command sends anything. They use
the SSH key Git signs with (`gpg.format ssh` and `user.signingkey`), or `--key <file>`.

```sh
npx @victorydriveventures/airlock-mcp commit sign --base main                   # after your last commit
git push origin HEAD refs/notes/airlock/<commit>  # `commit sign` prints this line
```

### As an in-toto statement

Since 0.1.18, `--in-toto` writes the same summary in a format that other tools know: an [in-toto](https://github.com/in-toto/attestation) statement in a
Sigstore bundle. It needs an ECDSA P-256 or Ed25519 key in a PEM file, not your SSH key:

```sh
ssh-keygen -t ecdsa -b 256 -m PKCS8 -N "" -f airlock-key          # once. Keep airlock-key private
ssh-keygen -e -m PKCS8 -f airlock-key.pub > airlock-key.pem       # the public half, for your repository
npx @victorydriveventures/airlock-mcp commit sign --base main --in-toto --key airlock-key
npx @victorydriveventures/airlock-mcp commit verify --base main --public-key airlock-key.pem
```

[cosign](https://github.com/sigstore/cosign) can check it without AirLock:

```sh
git notes --ref=refs/notes/airlock/<commit> show <commit> > record.json
cosign verify-blob-attestation --bundle record.json --key airlock-key.pem --insecure-ignore-tlog \
  --type https://victorydriveventures.com/airlock/attestation/commit/v1 --digest <commit> --digestAlg gitCommit
```

cosign checks who signed, and for which commit. Only `commit verify` also compares the list of files with the commit and fails when a tool ran
unchecked. **This key has no passphrase and no hardware behind it, so any program that can read the file can sign**, also an agent. With an SSH
key that needs a touch, that is not possible: then sign without `--in-toto`. `verify` accepts only the kind of signature you ask for. A commit
has one summary, and signing again replaces it.

### What the summary has

The summary is a Git note. It has the commit, the time span, how many tool calls were checked, refused, sent for approval or ran
unchecked, the names of the agents, the hashes of the policies, the ledger's length and hash, and a label for each changed file. It
counts the calls made in this repository, and those that do not say where they were made (all calls from before 0.1.15). Anyone who
can read the repository can read it. The time span starts a day before the work did, and `verify` works that out again from the commits.

### Which changes the record explains

Since 0.1.15, for Claude Code and Codex, both commands list the changed files:

| Label | Meaning |
|---|---|
| Covered | Recorded agent edits lead, without a gap, from the old text of the file to the new text |
| During a command | The file changed while a shell command that AirLock had checked was running. Since 0.1.16 |
| Partly covered | Agent edits were recorded, but something else changed the file too |
| Unknown | Nothing recorded explains the change |

**AirLock cannot tell a person's own edit from an agent that got around it.** Both are unknown. So is a notebook, a link, a file that
was made executable, and any work done before you updated. A label says where a change came from, not that it is safe.

**"During a command" is weaker than covered.** AirLock compares the repository just before a command with the repository just after it. Usually
the command made the change, but a person or another program could have made it at that moment, or while you were being asked for
permission. AirLock does not know what the command was meant to change. These changes stay unknown:

- those of a command that goes on in the background, or that was stopped;
- those in a folder the command names in another way than with `cd` or `git -C`;
- those of a command that changed more than 500 files, or that ran while more than 500 files were not committed.

This adds about 0.2 to 0.4 seconds to each shell command (measured on Windows 11, with up to 30,000 files). Where the first look takes longer than 1.5 seconds,
AirLock leaves that repository alone for the rest of the day.

Before an edit, AirLock works out what the file should become. It records the edit only if the file became exactly that, so a change
made while you were being asked for permission is not covered. Your receipts get keyed hashes, without file names or text. The signed
summary has the file names, which are in the commit anyway. `verify` works out the list of changed files itself, so a file that the
summary leaves out is unknown.

The labels do not fail the check. To require that every change is covered, add `--require-covered`. Most projects should not start there.

`commit verify` exits 1 when:

- the commit has no summary, or the summary was signed for another commit, edited, or signed with a key that is not listed;
- it does not go back far enough to cover the commits since `--base`;
- a tool ran without being checked, or although AirLock had refused it;
- `--policy <sha256>` is given and another policy decided a call. A passing run prints the hashes it saw;
- `--require-covered` is given and a changed file is not covered. A change during a command does not count as covered.

Refused calls do not fail it: a refusal is AirLock working.

### On GitHub

List the keys you accept in `.github/airlock-signers` on your default branch, one per line, in OpenSSH's allowed signers format:

```text
ana@example.com namespaces="airlock-commit" ssh-ed25519 AAAA...
```

Then add `.github/workflows/airlock.yml`:

```yaml
name: airlock
on: pull_request
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          fetch-depth: 0
          persist-credentials: false
      - env:
          HEAD: ${{ github.event.pull_request.head.sha }}
          BASE: ${{ github.event.pull_request.base.sha }}
        run: |
          git fetch origin "$HEAD"
          git fetch origin "+refs/notes/airlock/$HEAD:refs/notes/airlock/$HEAD" || true
          npx -y @victorydriveventures/airlock-mcp@0.1.18 commit verify --commit "$HEAD" --base "$BASE" --allowed-signers .github/airlock-signers
```

The signers list comes from the base branch, so a pull request cannot add a key for itself. GitHub takes the workflow file from the pull
request, so **a pull request can change its own check**. Require a code owner's review for changes under `.github/`. Never check out or run
the pull request's code in this job. To block merges, make the check required in the branch's rules. Every new commit, also after a rebase,
needs a new `commit sign`. Pull requests from forks have no summary in your repository, so they fail.

Up to 0.1.14 this page used `pull_request_target`, which GitHub now blocks in public repositories by default. The check then fails to
start. Use the workflow above instead of turning that protection off. A [public test](https://github.com/victory-drive-ventures/airlock-coverage-test)
has nine example branches, and planted changes that the check has to find.

### What it proves

It proves that someone with a listed key signed this summary for this commit. It is that person's statement, not proof of which
lines an agent wrote. The labels come from the signer's computer too, and someone who controls it can sign false ones:

- Work done while AirLock was off, or on another computer, is not in it. "No agent activity" can mean either.
- Only Claude Code and Codex report tools that ran unchecked. For other agents that count stays 0.
- An agent that can use your SSH key can sign too. A hardware key that needs a touch (`ed25519-sk` or `ecdsa-sk`) prevents that.

## Connected services

AirLock refuses a connected server's tools until it has rules for them. For these 56 it has them:

| Kind | Service, and its name in the command |
|---|---|
| Developer | GitHub (`github`), Linear (`linear`), Context7 (`context7`), Sentry (`sentry`), Atlassian (`atlassian`), Figma (`figma`), SAP UI5 (`sap-ui5`) |
| Productivity | Notion (`notion`), Slack (`slack`), Microsoft 365 (`microsoft365`)\*, Glean (`glean`)\* |
| Web | Playwright (`playwright`), Firecrawl (`firecrawl`), Exa (`exa`), Browserbase (`browserbase`)\*, Chrome DevTools (`chrome-devtools`) |
| Identity and devices | Okta (`okta`), Microsoft Entra ID and Intune (`entra`)\* |
| Security | CrowdStrike Falcon (`crowdstrike`)\*, Google Threat Intelligence (`gti`)\*, Bitsight (`bitsight`)\*, Microsoft Sentinel and Defender (`sentinel-triage`)\*, Splunk (`splunk`)\* |
| Cloud | AWS (`aws`), Azure (`azure`)\*, Vercel (`vercel`), Google Kubernetes Engine (`gcp-gke`)\*, Google Cloud Logging (`gcp-logging`), Google Cloud Monitoring (`gcp-monitoring`)\*, Datadog (`datadog-mcp`), PagerDuty (`pagerduty`) |
| Data and analytics | PostHog (`posthog`), Databricks (`databricks`)\*, BigQuery (`bigquery`), dbt (`dbt`)\*, Airbyte (`airbyte`)\*, Amplitude (`amplitude`)\*, Mixpanel (`mixpanel-mcp`)\*, ClickHouse (`clickhouse`)\* |
| Payments and commerce | Stripe (`stripe`), Plaid (`plaid`)\*, QuickBooks Online (`quickbooks`)\*, Shopify (`shopify`)\*, Coinbase (`coinbase`)\* |
| Health | FHIR by WSO2 (`fhir`) |
| Business | ServiceNow (`servicenow`)\*, Salesforce (`salesforce`), HubSpot (`hubspot`), Docusign (`docusign`)\*, NetSuite (`netsuite`)\*, BambooHR (`bamboohr`)\* |
| Google Workspace | Gmail (`gmail`), Google Drive (`google-drive`), Google Docs (`google-docs`), Google Sheets (`google-sheets`), Google Calendar (`google-calendar`) |

```sh
npx @victorydriveventures/airlock-mcp service add notion     # also: list, remove
npx @victorydriveventures/airlock-mcp service add --found    # since 0.1.17: every server your agents already have
```

`service found` shows the MCP servers in the settings of Claude Code, Codex, Copilot CLI and Antigravity, and in this folder's `.mcp.json`, and changes nothing.
`service add --found` adds the rules for those AirLock knows, and `setup` offers the same. AirLock knows a server by its address or package, not by its name, so
one that only calls itself `notion` gets no rules. The rules hold in every project and session. Run it again after an update to get newer tool lists; rules
you added yourself stay.

**\* Not tested on a real account yet (26 of 56).** Their rules use the tool list the server gave, the vendor's documentation or the
code of the server the vendor publishes, on 2026-12-24. They were tested against a stand-in server with the same tool names, in
Claude Code. Watch what the first few calls do, and tell us if a tool is refused that should not be.

Your agent talks to the service directly, so nothing passes through AirLock's makers. The hook judges each call by the tool's name:

| Kind of tool | What happens |
|---|---|
| Looks up names and ids, such as a channel search | Allowed, and treated as trusted. A channel's topic could still carry text that someone else wrote |
| Reads what others wrote, such as messages and pages | Allowed. After that, commands and changes are refused in that session |
| Changes something, such as sending a message | Allowed until then |
| Is on the service's refused list: such as merging, deleting records, moving money, deciding who has access, changing security settings, or running any code or API call it is given. `service add` prints the list | Refused |
| Anything else, including tools the service adds later | Refused. Since 0.1.17, a person can [approve one call](#allow-one-refused-call) |

So an agent that has read a page, an issue or a channel cannot edit or post in the same session, unless you [approve the call](#allow-one-refused-call).
A documentation lookup counts as outside content too, and Playwright can open and read pages but not click or type.

Some servers put reading and changing, or every kind of change, behind one tool. A rule that sees only the name cannot tell those
calls apart, so AirLock refuses the tool. That leaves Microsoft Entra ID and Intune, Bitsight, NetSuite, Stripe, PostHog, Coinbase and most of Google Cloud for reading, and AWS
for documentation. AirLock refuses deploying with Vercel, and SQL that can write in BigQuery and Databricks. ServiceNow's rules cover its ITSM server, and tools an administrator adds are refused. CrowdStrike's
are for the server you run yourself, not its hosted one. Google Workspace has one server for each product.
SAP UI5 is for building SAP apps, and doesn't reach the data in an SAP system. Plaid's server shows how your integration is doing, and
doesn't move money. Epic and Oracle Health (Cerner) have no MCP server of their own: `fhir` is WSO2's server, which reads their standard
interface. Patient records it reads also go to the company behind your agent's model, so check that you may share them.
`chrome-devtools` can open and inspect pages, but not run scripts in them.

Not covered yet: the records in a Veeva Vault, whose tools differ in each company. Vanta and Kong don't publish the names of their tools, each company picks its own tools in Workday and Snowflake, and
Rippling, Composio, Cloudflare and Square have one tool that can do almost anything. AirLock refuses their tools unless you write rules of your own.

**Claude in Chrome** needs no `service add` after 0.1.15. The agent can open and read pages. Once it has, clicking, typing and uploading are refused,
as with Playwright, and running a script in a page always is. A batch that opens a page and clicks is allowed in a session that has read nothing yet,
because the agent wrote all of it before it saw the page.

**Reading a service stays allowed after outside content,** and what the agent asks a service, that service sees. Tools that open any web
address are held more tightly: see below.

## After outside content

Once a session has read something other people can write, hidden instructions may be steering the agent. AirLock then refuses:

- **Commands, edits and posts.** `curl`, `wget`, `gh issue view` and the like in a shell command, or in a script it runs, count as reading outside content too. Since 0.1.21 so do `npm view` and `gh repo view`, unless they ask only for versions, dates or states.
- **Web addresses it does not know,** because an address can carry data out. The agent can still open a page it has opened before,
  one a search returned (not in Copilot CLI, which has no search tool), and any page on a host you allowed with `web allow <host>`.
- **Searches** that are very long, or hold an unknown address or something that looks like a key or an email address.

**Commands that only read still run** (new after 0.1.15): `git status`, `git log`, `git diff`, `git show`, `git blame` and a few more Git commands,
and `ls`, `cat`, `head`, `tail`, `wc`, `grep` and `pwd`, also joined with `&&`, `;` or `|`. The agent can read local files anyway. AirLock has to
be sure, so it still refuses a command with variables, wildcards, an output file or an option it does not know. It also refuses Git where the
repository's own settings or hooks can make Git start a program (such as `core.fsmonitor` or `diff.external`), and where there are submodules.
In Devin these commands stay refused, because Devin does not tell AirLock which folder a command runs in.

**In Claude Code, more of them run** (since 0.1.17), because its `Bash` tool is certain to be Bash or zsh:

- **More programs that only read,** such as `sed`, `cut`, `sort`, `uniq`, `diff`, `find`, `jq` and `rg`, without the options that write a file or start a program.
- **More of the shell's language:** patterns in quotes, several lines, `src/*.ts`, `~/`, and a variable with a name of one letter that the same command sets.
- **Still refused:** `$(...)`, loops, here-documents, writing to a file, and scripts such as `python -c`.

### Commands that can destroy work

`rm -rf` on your whole project or outside it, a forced push, `git reset --hard`, `terraform destroy`, `DROP TABLE` and similar commands wait for a person,
even when the session has read nothing. After 0.1.15 so do `npm publish`, `kubectl scale --replicas=0`, `aws s3 sync --delete` and SQL files that drop a table. Ordinary cleaning, such as `rm -rf dist`, does not. It is a list, so it does not catch every
harmful command, and the receipt of an allowed command says that AirLock did not judge it.

### Changes to the agent's own settings

Settings such as `.claude/settings.json` and `.codex/config.toml` decide which hooks run, so a change there can switch AirLock off. After 0.1.15
a person has to approve each one, also when a shell command makes it. A program that builds the file's name while it runs is not noticed.

### Allow one refused call

The refusal ends with a code. In your own terminal:

```sh
npx @victorydriveventures/airlock-mcp approve 4f2a1c9e                # this exact call, once
npx @victorydriveventures/airlock-mcp approve 4f2a1c9e --edits 15     # or file edits in this project, for 15 minutes
npx @victorydriveventures/airlock-mcp trust 4f2a1c9e                  # or trust the sites this session has read, until it ends
npx @victorydriveventures/airlock-mcp session reset 4f2a1c9e          # or, also with a code you used, forget everything this session has read (since 0.1.17; before: --session <id>)
```

The refusal also says when the session was locked, by which tool, and what that read (since 0.1.19). If the time is after your last unlock, the unlock worked and
something new locked the session. `session reset` lists what it forgets, and leaves a receipt.

In Claude Code, a session no longer stays locked by a command that never ran, for example because another hook refused it (since 0.1.20). AirLock takes
this from Claude Code's own record of the session, and leaves a receipt. When that record doesn't say so, the session stays locked.
The same goes for a single plain `curl` that never reached its site (since 0.1.21). To check only whether a site answers, `curl -s -o /dev/null -w "%{http_code}" <address>` doesn't lock at all.

It shows you the whole call first. The agent cannot run this itself, the session stays marked, and the receipt says that you approved it. Payments
and customer records can't be approved this way. [What it covers](https://github.com/victory-drive-ventures/airlock-protocol/blob/main/packages/cli/README.md#approve-and-web).

`trust` is new in 0.1.17. It lists the sites and services the session has read, and once you agree, they no longer stop commands and edits in that
session, for at most 12 hours. Whoever can write on those sites can then instruct your agent, so don't use it for sites where strangers write.
Reading anything else locks the session again. Web searches can't be trusted.

Also new in 0.1.17:

- **All of it on one page** (since 0.1.22). Run `npx @victorydriveventures/airlock-mcp trust` in a project's folder. A page on your computer lists what AirLock suggests: your own site, by the email address in your Git settings, official documentation, Context7, and the
  GitHub owners your projects come from. It also lists the projects your agents know, and you can type other sites. You tick what you want, and one passkey signature covers exactly that for 30 days (`--days`, at most 90).
  Your own site and the documentation are ticked beforehand. A GitHub owner is ticked only if you have pushed there from this computer. Other owners and Context7 are not, because a copied project or strangers can influence them. AirLock finds the suggestions on your computer
  and sends nothing anywhere. A site where anyone can post, such as github.com or Gmail, is never accepted. Run it again to change your choice, for example after you start a new project.
  The page also says how many stops each choice would have prevented in the last 30 days, and lists the sites that stopped your projects most. For that, AirLock keeps a small
  file on your computer with the project, the time and the name of the site or service, but no addresses, commands or text. It never affects a decision.
- **It learns what to suggest** (since 0.1.25). When a site was the only reason for three stops in a project, AirLock suggests it: on this page, in `trust list`, and on your phone under "Sites you trust". There, one tap and
  your passkey trust that one site in that one project for 30 days. You can also say "Don't suggest", or `trust never <site>`, and see and end what you trust now. Trust that your agents use is offered again in its last week.
  AirLock never trusts a site by itself, never suggests one that it knows strangers can write on, and does not look at your browser's history. An agent can be led to a site again and again, so a suggestion is no
  recommendation: ask yourself whether a stranger can write there.
- **A trusted site.** Run `npx @victorydriveventures/airlock-mcp trust site docs.example.com` in a project's folder. For 30 days (`--days`, at most 90), reading that site doesn't
  lock sessions in that project. Since 0.1.21, this also covers your own repositories inside that folder, and those you add later: the ones without a remote, or whose remotes
  all belong to the same owner as the project's own. Clones of other people's repositories and submodules are not covered, and the page lists what is. Trust you gave before 0.1.21
  keeps to its one project until you run the command again. It takes a passkey. Choose only sites where strangers can't post, such as your own documentation. AirLock refuses the best known ones where
  they can, such as GitHub, npm and Stack Overflow, but can't know them all. `trust list` and `trust remove` show and end it.
- **Official documentation** (since 0.1.24) no longer locks a session: a fixed list of sites that their makers write, such as nodejs.org, docs.python.org and docs.github.com.
  Parts where visitors share code still lock, and so does text that looks like instructions to your agent. If you want none of this: `trust docs off`.
- **Context7 and owners on GitHub** (since 0.1.21). `trust service context7` covers Context7. Anyone can publish there, so decide that for yourself. `trust github <owner>`
  covers what one owner publishes on GitHub: commits, releases and the main branch, but no issues, pull requests or comments. Your project's own repository needs none of these.
  Since 0.1.22 that also holds for its pages on github.com that only the owner writes, in `WebFetch` or a browser: the front page, releases, main branch and commits.
- **Messages between your sessions** (Claude Code). A session that has read outside content can still send a message to another session on the same computer. That session
  is then locked as well, for the same sites and services, so you can trust them there in the same way. AirLock must also run in the other session, and it must have had a
  prompt in the last 24 hours. A message that AirLock didn't see being sent, such as one from another computer, locks the session too.
  In the Claude desktop app, messages to another of its sessions work since 0.1.21. There, a session that has read outside content needs your approval for each one.
- **The Claude desktop app and Claude Code.** Since 0.1.21, 50 more of their own tools have a rule, such as the Terminal panel, `Monitor`, worktrees, new sessions, scheduled tasks
  and several browser steps at once. What only shows the app's own state always works. What can show other people's text, such as another session or a terminal, locks the session.
  A command for the terminal or a monitor is read like one for Bash, so the agent can't type an approval there. If it uses a tab again, AirLock doesn't know which folder that tab
  is in. Tools that merge code, delete sessions, run a script in a page or control your whole computer still have no rule.
- **A tool without a rule** can be approved for one call. If its name says that it can delete, pay, publish, run code or change access, that takes a passkey. What it
  answers counts as outside content. Tools on a service's refused list can't be approved.
- **Signs of an injection.** When an answer holds hidden characters, or text such as "ignore all previous instructions", you get a warning, and that session can no longer be
  trusted as a whole. This is a list of patterns that misses most careful attacks, so nothing depends on it: outside content locks the session either way.
- **Pages from your own computer** (`localhost`, `127.0.0.1`), such as your development server, no longer lock the session when a web tool or the browser opens them, as was
  already so for `curl`. AirLock can't tell when such a page shows text from outside, such as comments from a database. Other addresses in your network still lock it.
- **A safety copy** (since 0.1.22). Before a command runs that you approved and that can delete files or reset a Git project, AirLock copies the project's uncommitted files to
  `~/.airlock/saved`, and says so in Claude Code. `npx @victorydriveventures/airlock-mcp saved` lists the copies, and `saved restore <id>` brings one back. A file that has other content now
  stays, with the saved one beside it. Not covered: databases ([those have copies of their own](#keep-copies-of-your-databases)), cloud services, files that Git ignores, and files whose names say that they hold a secret, such as `.env`. A copy takes at
  most about 3 seconds and 300 MB, and AirLock tells you what didn't fit. It keeps the newest 20, for 30 days.
- **Your project's own checks**, such as `npm test`, `npm run lint` or `cargo test`, still run after outside content. Since 0.1.22 that includes scripts such as `test:unit` (but not `lint:fix`
  or `test:deploy`), one test file that Git knows, `opa test <folder>`, and `cd <folder> &&` before it, inside the same repository. They stop if the session has downloaded something with a command, cloned a repository, or changed anything since.

### Approvals ask for a passkey

A program can type a code into a terminal, but it cannot give your PIN, face or finger. So since 0.1.24 every approval asks for a passkey, and there are no typed codes any more.
Your first approval makes one, which takes a moment. Or make it now:

```sh
npx @victorydriveventures/airlock-mcp passkey add laptop
```

`approve` opens a page on your own computer. It shows the exact call, and your passkey signs that call only, for one use. `trust`,
`service rule`, `web allow`, `pin approve` and `session reset` ask for it too. The receipt says which passkey approved the call.

- **Add a second one as a spare.** Adding or removing a passkey needs one that you already have.
- **It does not stop everything.** A program that runs as you and knows AirLock's files can still replace the list of your passkeys, unless an administrator locks it: `passkey lock`. [Known limits](https://github.com/victory-drive-ventures/airlock-protocol/blob/main/SECURITY.md#known-limits).
- **AirLock guards against your agent, not against someone who uses your unlocked computer.** Lock your screen when you step away.
- It needs a browser on the same computer, and a passkey that makes ES256 signatures.

### Answer from your phone

New in 0.1.21, and early: it has been tried on one iPhone, with Claude Code. With Codex CLI 0.180.0 and Copilot CLI 1.0.129 it has been tried on Windows, with a simulated phone. When AirLock stops a call while you are away, you can allow it, deny it or stop the agent from your phone.
Your computer serves the page itself, so there is still no AirLock account and no server.

**It is available now, and everyone sets up their own.** There is no app store download and no link to share: each person's own computer serves their own page. Never share your address with other people.

**You need:** a computer with AirLock connected to your agent ([setup](#connect-your-agent); if you did that before 0.1.21, run it once more), a phone with a screen lock, and [Tailscale](https://tailscale.com/download) on both. Tailscale is a
separate product, free for personal use, that gives your devices a private network of their own. Allow about five minutes, once.

```sh
npx -y @victorydriveventures/airlock-mcp@latest phone
```

Run it in a terminal of your own, because your agent cannot do this for you. It leads you through four steps, and goes on by itself when a step is done:

1. **A passkey on this computer.** Your browser opens. Use your fingerprint, your face or your PIN.
2. **Tailscale on this computer.** Install it, sign in and connect.
3. **Tailscale on your phone.** Scan the QR code to get the app, sign in with the same account, and turn it on. AirLock then asks before it turns on your private address. It never makes the address public,
   and leaves alone what you already serve.
4. **Pair your phone.** Scan the QR code with the phone's camera. The phone makes a passkey of its own.

Then press "Turn on alerts" on the page. On an iPhone or iPad, first add the page to the Home Screen (Share, then Add to Home Screen), open it from there and sign in.

**After that, run the same command each time you step away, and leave it running.** Lock your screen. Your agent keeps working. You keep control.

Since 0.1.24 the computer stays awake while `phone` runs, and its screen can still turn off and lock. Keep a laptop plugged in, with the lid open: a closed lid still puts it to sleep, and some laptops
sleep on battery all the same. If it did sleep, `phone` and the page say from when to when. No setting of your computer is changed.

**If something does not work,** run this at the computer. New in 0.1.24. It names what is wrong, such as Tailscale being off on your phone, and the one thing to do first:

```sh
npx @victorydriveventures/airlock-mcp phone check
```

**Lost your phone?** Its passkey needs your face, finger or PIN, so whoever finds it cannot approve anything. Do this anyway, from any computer for the first step:

1. Remove the phone at [login.tailscale.com/admin/machines](https://login.tailscale.com/admin/machines). It can then no longer reach your computer.
2. At your computer, run `npx @victorydriveventures/airlock-mcp passkey list`, and then `passkey remove <the phone's name>`. This signs it out, and what it trusted or unlocked ends.
3. Pair your new phone: `npx @victorydriveventures/airlock-mcp phone setup`.

If you have a private HTTPS address of your own that leads to port 47616 on this computer, use that instead: `phone add my-phone --address https://laptop.example.com`.

`phone` shows the calls that wait, for as long as it runs, and the page on the phone
then opens them by itself. Both commands warn you when your address does not lead to this computer. In another browser on the same phone, sign in with the phone's passkey.
AirLock refuses the call at once, as always. Your agent then waits for your answer with the `airlock_wait` tool, and repeats the call if you allowed it.

- **Allow once covers one exact call, in one folder, once.** Your phone cannot allow a change to your agent's own settings, or start an agent again that you stopped.
  Only the words in which an agent describes a shell command to you may differ when it repeats the command. They have no effect, so the page leaves them out.
- **It can trust the sites a session read.** When a call was refused only because of outside content, and AirLock can name every source, the page also offers "Allow and trust"
  with their names. For 4 hours, those sources then no longer lock that one session, so you get fewer requests. Your passkey signs the names you saw. If the session read more in the
  meantime, AirLock refuses and shows you the new list. Trust gives up protection: if one of those pages carries hidden instructions, AirLock no longer stops what they lead to for that
  reason. Destructive commands still ask you. If you don't know a site, use Allow once.
- **It can unlock a session for 15 minutes.** New in 0.1.22. When AirLock cannot name everything the session read, for example after a web search, trust is no help, and the page offers "Unlock for 15 minutes" instead.
  It first shows you what the session read, by name or by the tool that read it, and your passkey signs exactly that. In that time the session may run commands, change files and send data without asking, so if any of
  that text was hostile, it can steer your agent. Something new without a name, or from a place that was not on the list, locks the session again at once. Destructive commands still ask you. AirLock does not offer it
  when something the session read looked like instructions to your agent: that takes `session reset <code>` at your computer. To end it early, run `approve revoke` there.
- **It shows what each agent is doing,** and since 0.1.25 for how long. "Live" lists every agent that has made a step since you started `phone`: its app, its project, its latest commands, and whether it is
  working, needs you, has finished, has a question, or is on one long step. It also says when a session is locked, and what it read. Agents show up at their next step.
- **It answers your agent's questions.** New in 0.1.23, for Claude Code. When Claude asks you something with fixed choices, the page shows the question and its choices. Pick one and confirm with your passkey. The question also stays
  open at your computer: the first answer counts, and the other one goes away. The page says that your agent wrote it, and warns you when the session has read outside content. An answer is only an answer: a risky command
  still asks you by itself. You cannot type an answer of your own, and a question where you may pick more than one waits at your computer. So does a question that your agent just writes in its reply: AirLock does not see those.
  We tried this on Windows with one iPhone, and with Claude Code 2.1.358 run the way the desktop app and VS Code run it. With Claude Code in a plain terminal we tried it on Windows, with a simulated phone.
- **It can stop an agent,** any of them, also one that asked for nothing (since 0.1.23). "Stop this agent" refuses everything that session tries next, reading included, until you unlock it at your computer with
  `session reset <code>`. A command that already runs is not cut off.
- **You can clear old requests.** New in 0.1.25. "Clear" takes one request off the page, and "Clear all" every request you see. This never allows anything, and your agent hears that you did not. Requests you answered or cleared move to
  "Past". When you unlock a session with `session reset`, its requests that only waited because of outside content go away by themselves. A command that can destroy work still waits for you.
- **"While you were away" sums it up.** New in 0.1.23. It says how many steps ran, what AirLock stopped and why, what you answered, and what needs you now. When you are back, Ctrl+C prints a short version in the terminal.
- **It shows your receipts.** New in 0.1.24. "Receipts" lists the newest decisions, or only what was stopped: the tool, the reason, the agent, and the time. Your computer checks the whole signed record first, and
  the page says whether anything in it was changed or removed. Receipts hold no commands, so none are shown. New ones appear when an agent ends its turn.
- **"Live" and "While you were away" come from your computer only.** While `phone` runs, AirLock notes each step in its own folder: the command, the file name or the web address without what follows `?`, and never what a file holds. Your phone reads that
  from your computer. We get nothing, and the notes are deleted when `phone` stops. AirLock takes out what looks like a password or a key, but it goes by the look and can miss one. Your receipts still hold no commands.
- **It can alert you.** Your computer sends each alert itself, through the push service of your phone's browser: Apple's, Google's, Mozilla's or Microsoft's. That service learns when your phone gets an
  alert, and nothing about the call: the alert has no content. `phone` has to be running, and the computer awake: see above. Since 0.1.23 it can also tell you when an agent has finished its turn, if you
  choose that on the page. Not every agent says when it finishes.
  When Claude Code asks you a question, you get an alert once it has waited a minute without an answer. It says that your agent has a question and in which project, which your phone reads from your computer. The push service learns neither.
- **Your agent needs AirLock's MCP server** for `airlock_wait`. Without it, tell the agent to try again when you are back. In Claude Code, AirLock's plugin has it, and Claude doesn't ask you
  before it waits.
- **In Claude Code, your yes answers both.** Claude Code has its own permission question, and nobody is at the computer to answer it. A yes from your phone answers that too, for this
  exact call. Your own deny and ask rules in Claude Code still count. Calls that AirLock doesn't stop get no request on your phone, so Claude Code can still ask about those at the
  computer. Before you leave, allow the kinds of command you expect.
- **Codex and Copilot still ask their own questions** at the computer, also about a call that you allowed from your phone. Before you leave, allow the kinds of command you expect. In Copilot CLI, also
  allow the tool that waits: `copilot --allow-tool 'airlock(airlock_wait)'`.
- Keep the address private to your own devices. A stranger who reaches it sees only a page to sign in, but should not reach it at all.
- To remove a phone: `passkey remove my-phone`.

## Walls around commands (Claude Code)

New in 0.1.25, for Claude Code on a Mac, on Linux or in WSL 2. Not on Windows itself, where Claude Code has no sandbox.

AirLock reads a command and judges it, so a new disguise can get past it. A wall doesn't read. With this on, a command can change only the project it runs in and
temporary files, and it can reach only the sites you allow, however it is written. On Linux and on a Mac, `setup` offers this too:

```sh
npx @victorydriveventures/airlock-mcp walls on --allow api.example.com
```

Claude Code builds the walls: this turns on [its own sandbox](https://code.claude.com/docs/en/sandboxing). AirLock adds four things:

- **It tries them first,** with your Claude Code, in a throwaway folder. If they don't hold, nothing is changed. `walls check` tries them again at any time.
- **It looks before every command whether they still stand.** A project's own settings can switch Claude Code's sandbox off, also when you turned it on. AirLock then runs no command there.
- **It asks you when a command wants to run outside,** each time. Claude Code lets an agent ask for that, for example for Docker, or for a site that is not on your list.
- **It protects its own folder and the settings of your agents** from every command inside.

When a command wants to run outside, Claude Code asks its own question too. If you allow it from your phone, that answers both, also when a rule of your own in Claude Code says to ask. If you allow it at the computer, answer Claude Code there as well.

On Linux and in WSL 2 it needs the programs `bubblewrap` and `socat`. The sites of the common package managers are allowed from the start; `--no-packages` leaves
them out. `walls` says what is allowed now, and `walls off` puts your old settings back. Start Claude Code again after each change.

**On a Mac, the walls also block two everyday things:** `git init`, and any program that opens a local port, such as a dev server or some tests. Your agent can ask to run
those outside, and AirLock then asks you each time. Claude Code has a setting that allows local ports, but it also opens every other service on your Mac, such as a
database, to every command. So AirLock leaves it off. On Linux and in WSL 2 both work.

**Copilot CLI and Codex** have sandboxes of their own, and AirLock does not manage them yet. Starting Copilot with `copilot --sandbox` kept commands from changing files outside the project when we tried it on Windows, but they could still reach
a web server on the same computer. If you only save that setting in Copilot, it switches itself off where it cannot run, and commands run without it. We could not get Codex's sandbox on Windows to run ordinary commands in our test.

**What the walls don't do:** a command can still change or empty anything in its own project, also a database there: [keep copies](#keep-copies-of-your-databases). It can send data to a site that you allowed, and read most of your files.
They cover the commands of Claude Code, not its connected services or its other tools, which AirLock checks as before. Anthropic says that its sandbox is no
security boundary: a flaw in it or in the system is a way out.

## Keep copies of your databases

New in 0.1.25. A command may change its own project, and one that looks harmless can empty a database there. Neither rules nor walls help against that. A copy does:

```sh
npx @victorydriveventures/airlock-mcp saved databases on
```

Before your agent runs a command, AirLock then copies the SQLite and DuckDB files of the project, also those that Git ignores, if they have changed. It does so every 10 minutes at most, and always before a risky command
that you approved. It keeps the newest 3 copies and the first of each of the last 7 days, so many bad copies can't push out the good one. `saved list` shows them, and `saved restore <id>` brings one back. If something is
in its place, the saved one goes beside it.

It is off until you switch it on, because the copies hold everything that is in your databases. They stay in `~/.airlock/saved` on this computer, not encrypted. Not covered: servers such as Postgres or MySQL, databases
in the cloud, anything beyond 200 MB in one copy, and what changed in the minutes since the last copy. If a program writes during the copy, AirLock tries again, and tells you when you restore it if that did not help.

## Keep a copy your computer cannot change

Your receipts are signed on your own computer, so someone who controls it could replace them all. An organization can run a collector that
keeps its own copy and signs for it with its own key:

```sh
npx @victorydriveventures/airlock-mcp audit connect https://audit.example.com --key collector.jwk --token-file token.txt
```

Off until you connect it. Receipts name tools, agents and decisions, and hold no arguments and no output. This package has no collector:
[what one must do](https://github.com/victory-drive-ventures/airlock-protocol/blob/main/AUDIT-COLLECTOR-v1.md).

## How the service rules are applied

The rules also go by the server's name in your agent: give it the name above, and the service's own address. They are in
`~/.airlock/service-tools.json`, which AirLock ignores when `AIRLOCK_TOOL_MAP` names a file of your own.
The services without a \* were tested live, in Claude Code only (2026-12-24 to 2026-12-26). The rules use the names Claude Code gives these tools.

## Pin what a server says about its tools

An MCP server can change a tool's description after you have started to trust it, and the description is text your agent follows.
`pin` puts a small relay on your computer between your agent and one server:

```sh
claude mcp add files -- npx -y @victorydriveventures/airlock-mcp pin run files -- npx -y @modelcontextprotocol/server-filesystem .
npx @victorydriveventures/airlock-mcp pin approve files     # after your agent has started it once
```

Until you approve, your agent sees none of the server's tools. After that it sees each tool only while its name, description, parameters
and hints are exactly what you approved. If something changes, the tool is taken away, calls to it are refused, and `pin approve` shows
what changed. `pin show files` shows the same without approving. The server's own instructions are pinned too.

`pin approve` runs only in a terminal, and asks you to type the server's name. Limits: it compares what the server *says*, so it
cannot notice a server that does something new behind the same words. Prompts and resources are not pinned. A program running as you
can edit the approvals in `~/.airlock/pins`. AirLock's hooks still judge every call, so a pinned server needs rules as well.

## Limit helper agents (Claude Code)

A helper agent can do whatever the agent that started it can. To give one type of helper less:

```sh
npx @victorydriveventures/airlock-mcp lease limit reviewer --can read          # read, web, change, agents
npx @victorydriveventures/airlock-mcp lease list                               # also: unlimit <type>, verify <hash>
```

On a helper's first call AirLock signs it a lease, and checks each of its calls against it. The lease is never wider than that of the
agent that started it, so a helper started by a limited helper is limited too, and one that asks for more is refused. Each receipt
names the lease; `lease verify <hash>` checks its signatures, and those of its parents, without a network.

- A helper can always hand its report to the agent that started it, whatever its limit (since 0.1.21).
- With no limits set, nothing changes. Claude Code only: the other agents do not tell AirLock enough about their helpers.
- `change` includes running commands, and a command can also read, use the network or change these limits.
- Claude Code does not tell the hook which agent started a helper. If more than one could have, the helper gets only what all of them have.
- A lease lasts 24 hours at most. Uses are not counted.
- Like receipts, leases are signed with a key made for the purpose and then thrown away. A program running as you could make its own.

## Post-quantum signatures

With Node 24 or later, each time AirLock seals your receipts it signs them twice: with ES256, and with ML-DSA-65, a post-quantum
signature. Older Node versions use ES256 only. To check that your newest receipts have both:

```
npx @victorydriveventures/airlock-mcp receipt verify --ledger opfs --require-pq
```

The signatures show that sealed receipts were not changed. They do not stop someone who can replace the whole folder, keys
included; `receipt backup` and `audit` are for that.

**Stronger setting.** Set `AIRLOCK_PQ=ML-DSA-87` where your agent runs, to seal with ML-DSA-87 and a SHA-384 of the ledger. AirLock then
seals with nothing weaker: without Node 24 it keeps the receipts and exits 1. With it set, `--require-pq` also refuses ML-DSA-65.
This is not a claim of CNSA 2.0 compliance, which also needs a validated product.

## Why was this allowed or refused?

```sh
npx @victorydriveventures/airlock-mcp receipt replay 12     # the receipt's number, or the start of its hash
npx @victorydriveventures/airlock-mcp policy check
```

`receipt replay` decides a past call again with the exact policy and tool map that decided it, which AirLock keeps in
`~/.airlock/copies` since 0.1.11. It shows what the call was treated as, whether earlier outside content caused the refusal, and
whether today's policy would decide the same. It cannot say why the model made the call. Receipts do not record amounts, so for
a rule that depends on one it answers "cannot tell" (exit 3).

`policy check` runs AirLock's own policy on every combination in a fixed set of 86,400 inputs and lists conflicts, rules nothing
reaches and unexpected allows. Each receipt's context names the hash of that result. It is exhaustive for that set only, and not a
proof that the policy is safe.

## Trial: files that someone else wrote

AirLock treats most local files as trusted, although a README in a repository you cloned can carry instructions like a web
page. Since 0.1.17, two kinds count as outside content: files in a repository that the same session cloned from someone else, and text documents of installed
packages. For the rest there is a trial. Since 0.1.11 it notes when an agent reads a file from an installed package, your Downloads folder, or a repository that was
cloned and in which nobody has committed on this computer. It also notes which later actions it would have blocked. **The trial only
records this and blocks nothing.** Your receipts page shows the counts. It sees files opened with a reading tool, not `cat` in a
shell command or a search.

## MCP server

```sh
airlock-mcp --stdio
airlock-mcp --http 8931    # 127.0.0.1 only; needs AIRLOCK_HTTP_TOKEN (32+ characters)
```

| Tool | Does |
|---|---|
| `airlock_check` | Evaluates one tool call and returns the decision with a signed receipt. It blocks nothing |
| `airlock_ledger_verify` | Recomputes the receipt chain and checks every seal |
| `airlock_wait` | Waits up to 25 seconds for a person to answer a refused call. It cannot allow anything |

A refusal is the JSON-RPC error `-32001` of AIRLOCK-WIRE-v1. Over HTTP, a request without the token gets a
`401` challenge. This server verifies no step-up proofs, so a challenged call stays refused.

The same file also runs the `gate`, `receipt`, `commit` and `session` commands, so a plugin needs one
entrypoint.

## For a whole computer: Claude Code's managed settings

With `connect claude-code`, a project's own `.claude/settings.json` can still switch AirLock off: with `disableAllHooks`, or with an
`env` that sets `NODE_OPTIONS` or `AIRLOCK_TOOL_MAP`. Read that file before you open a project someone else made.

An administrator can close that gap. This runs AirLock for everyone who uses the computer, in every project:

```sh
npx @victorydriveventures/airlock-mcp connect claude-code --managed --services github,slack
```

Run it as administrator (Windows) or root (macOS, Linux), or from your device management tool. Node.js must be installed for the
whole computer, because AirLock refuses one that a user could replace. It writes two things, which users can read but not change:

| | AirLock and its rules | Claude Code's managed settings |
|---|---|---|
| Windows | `C:\Program Files\AirLock` | `C:\Program Files\ClaudeCode\managed-settings.d\50-airlock.json` |
| macOS | `/Library/Application Support/AirLock` | `/Library/Application Support/ClaudeCode/managed-settings.d/50-airlock.json` |
| Linux | `/opt/airlock` | `/etc/claude-code/managed-settings.d/50-airlock.json` |

- **Services:** only those after `--services` get rules. A user's own `service add` and `AIRLOCK_TOOL_MAP` are ignored. An update
  without `--services` keeps the rules that are there.
- **Check it:** in Claude Code, `/status` should list Enterprise managed settings. It needs Claude Code 2.1.295 or later.
- **Other managed settings:** if they come from the Claude admin console, an MDM profile or the Windows registry, Claude Code may
  skip this file. Add the hooks from it there instead.
- **Remove it:** run the same command with `--remove`. Receipts stay in each person's `.airlock` folder.
- **Limits:** Claude Code only. It stops a project, or a person's own settings, from switching AirLock off. It is not a sandbox:
  an administrator can change it, people can edit or delete their own receipts and reset their own sessions, and someone who
  controls how their programs start (`LD_PRELOAD` on Linux, for example) can still interfere.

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
