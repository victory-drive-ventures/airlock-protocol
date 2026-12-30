# The airlock commands

These ship in [`@victorydriveventures/airlock-mcp`](../mcp). Run them with `npx @victorydriveventures/airlock-mcp <command>`,
for example `npx @victorydriveventures/airlock-mcp receipt verify --ledger opfs`. Below, `airlock` stands for that.

Fail-closed policy gate and receipt sealing for AI agent tool calls. Local only: no model, and no network except `receipt anchor`, `audit` and `phone`, if you use them.

Patent pending. Licensed under Apache-2.0. Documentation: <https://victorydriveventures.com/airlock/>

```sh
airlock gate --hook pre-tool-use --fail-closed    # hook payload on stdin
airlock observe --hook post-tool-use              # after a tool: was it checked?
airlock observe --hook user-prompt-submit         # Claude Code: did another session send this?
airlock question --hook permission-request        # Claude Code: may a paired phone answer this question?
airlock receipt seal --ledger opfs                # prints the ledger hash
airlock receipt verify --ledger opfs [--require-pq]
airlock receipt backup (--folder <path> | --off)
airlock receipt replay <number | hash>            # decide a past call again
airlock audit (connect <https address> --key <public key file> --token-file <file> [--device-key <SSH key file>] | status | send | off)
airlock policy check [--json]                     # the policy on a fixed set of inputs
airlock commit sign --base <branch> [--in-toto --key <PEM file>]   # a signed summary for one Git commit
airlock commit verify --base <rev> (--allowed-signers <file> | --public-key <PEM file>)
airlock service (list | add <name> | remove <name>) [--as <server>]
airlock service rule <tool> (lookup | outside | change | none)
airlock lease (list | limit <helper type> --can read,web,change,agents | unlimit <helper type> | verify <hash>)
airlock pin (run <name> -- <server command> | show <name> [tool] | approve <name>)
airlock approve (<code> [--edits <minutes>] | revoke)
airlock trust <code>
airlock trust (site <host> | docs | service context7 | github <owner>) [--days <n>] | trust list | trust remove (<host> | docs | context7 | github:<owner>)
airlock passkey (list | add <name> | remove <name> | lock | unlock --account <account>)
airlock web (list | allow <host> | remove <host>)
airlock session reset <code>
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

### What is in the call

The tool's name decides which rule applies. Then the gate reads the call itself, and can move it to a stricter rule of the same policy:

| `content` | When | What happens |
|---|---|---|
| `downloads` | A shell command that fetches from the internet: `curl`, `wget`, `Invoke-WebRequest`, `gh issue view` and the like. Since 0.1.21 also `npm view`, `npm search`, `gh repo view` and `gh run view`, unless they ask only for facts such as `npm view x version` or `gh run list --json status`. Not from this computer | Allowed, and the session then counts as having read outside content |
| `destructive` | A command that can destroy work: `rm -rf` on the whole project or outside it, a forced push, `git reset --hard`, `terraform destroy`, `kubectl delete`, `DROP TABLE` and the like | Held until a person approves that one call, also in a clean session |
| `sends_address` | After outside content: a web address that is not known | Refused, as `mcp.network.post_webhook` |
| `sends_search` | After outside content: a search with an unknown address, over 256 characters, or with something that looks like a key, a hash or an email address | Refused, the same way |
| `network_path` | Reading a file on another computer (`\\server\share`) | Counts as reading outside content; refused after it |
| `control` | A command or an edit that would change AirLock: its approvals, its records, or whether it runs | Refused, always |

An address is known when the session has opened exactly that one before, when a search returned it, or when a person allowed its host with
`web allow`. Search results are seen in Claude Code, Codex, Devin, Grok Build and Antigravity, and only where the search tool itself puts an address,
never in text that a model or a page wrote. In Antigravity those are Google's own redirect links, so opening the page's direct address still
needs an approval. Codex's own hosted search calls no hook, and Copilot CLI has no search tool: there, a second page needs an approval or an allowed host. AirLock keeps keyed hashes of known addresses, not the addresses.

**Scripts are read too:** a shell script that a command runs, the commands behind `npm run`, and a program in another language that this session
wrote itself. A program it did not write is not read, because running your project's own code should not lock the session.

**Also when one command writes a script and runs it** (since 0.1.21): the file does not exist yet when AirLock is asked, so AirLock reads the text from
the command. It cannot read text that a command decodes or puts together while it runs, such as `base64 -d > x.sh; sh x.sh`.

**An ALLOW for a command does not say that it is harmless.** `destructive` is a list, so AirLock misses what is not on it, and the receipt of every
other command says that nobody judged it. `rm -rf dist`, an ordinary push and `terraform apply` are allowed in a clean session.

It reads text. A program that builds a command while it runs is not noticed, and one that builds an address only in the common forms.

**Since 0.1.17, some local files count as outside content:** files in a repository that this session cloned from someone else, and a README or other
text document of an installed package, opened with a reading tool or with a command such as `cat` or `grep`. Another repository of the same owner as
your project doesn't count, nor does the source code of a package.

### The context record

Receipt v1 has no room for these facts, so the gate writes them beside it. In the ledger they are `unmapped.context`:

| Field | What it is |
|---|---|
| `receipt_sha256` | SHA-256 of the canonical receipt it belongs to |
| `policy_sha256` | SHA-256 of the policy file that decided, or `null` when none did |
| `policy_check_sha256` | Hash of the `airlock policy check` result for that policy; absent when you use a policy of your own |
| `tool_map` | `builtin_sha256` for AirLock's own tool classification, `operator_sha256` for the bytes of your `--map` file, or `null` without one |
| `content` | What the call held, from the table above; absent when nothing stood out |
| `approval` | `id`, the code of the refused call, `scope`, `call` or `edits`, and `passkey`, the thumbprint of the passkey that signed; absent without an approval |
| `action` | HMAC-SHA256 of the exact call: the RFC 8785 form of `{"args":...,"tool":...,"v":1}`. `kid` names the key |
| `agent` | `main` for the lead agent, a short hash for each subagent, or `null` when the app does not say |
| `app` | The `mode` (permission mode) and `model` the app reported, or `null` |
| `call` | A hash of the app's own id for the call, where `observe` also runs; otherwise `null` |
| `outcome` | `ran` or `failed`, with milliseconds, as known when sealed. `finished` from Codex, which does not say if a command failed. `null` when no result was seen |
| `project` | The Git repository the app was working in, as a keyed hash. Left out when it is not known |
| `files` | From Claude Code and Codex: the files an editing tool changed exactly as it asked to. For each, keyed hashes of its path and of its text before and after |
| `command_files` | From Claude Code and Codex: the files that changed while this shell command ran, by the command or by something else at that moment. The same keyed hashes, of any content up to 8 MB |

An ALLOW is AirLock's answer, not proof that the tool ran: the person may still decline it in the app. With no `outcome`, it was declined, stopped partway or still running.
It never holds what a tool returned. After a search, `observe` saves a keyed hash of each address it found, outside the record.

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
The Claude Code and Codex plugins set it up. In Devin, Grok Build and Antigravity it runs after a web search only, for the addresses
it returned, and adds no receipts. In the first two, it adds a receipt when a tool ran but should not have:

| `action` | Meaning |
|---|---|
| `airlock.receipt.missing` | The gate has no record of the call |
| `airlock.refusal.ignored` | The gate refused the call, and it ran anyway |

It also adds an `airlock.edit.late` receipt, with the status `ALLOW`, when another session sealed an edit's receipt before the edit was
done, or while a command was still running. That one is not a warning: it holds the `files` or `command_files` the first receipt could not.

The two in the table have the status `CHALLENGE_REQUIRED`, because a person should look; nothing was blocked. Their context record
has no policy or tool map, because no policy decided. The app also shows a warning. Exit 0 means it looked, 1 that it could not.

It finds a gate that was skipped, not a computer where every AirLock hook is off: then nothing runs to notice. An ALLOW with
no later event proves nothing either, because the person may have declined the call. AirLock keeps small marker files for each
call for 7 days, so a call that takes longer is reported as missing. So is a call that was running during an AirLock update.

### Calls that something else refused

The gate marks the session before a call runs. If another hook, or the classifier of auto mode, then refuses that call, Claude Code runs no hook that says so. Before it
refuses a later call, the gate therefore looks at the end of Claude Code's own record of the session (`transcript_path`). It takes the mark away only when that record
names every call that brought outside content in as refused before it ran, and no hook saw one of them run. It adds an `airlock.session.never_ran` receipt. If such a
call turns out to have run after all, the session is marked again, with an unknown source. A missing, late or unfamiliar record changes nothing, and other labels stay.
Someone who can already write to that record as you could change AirLock's own files too.

### Messages from another session

In Claude Code, `airlock observe --hook user-prompt-submit` runs for every prompt. A message from another session arrives as one, also in the middle of a task.
The gate has noted what the sender had read, and this hook marks the receiving session with the same labels and sources before its agent sees the message. It adds an
`airlock.session.message` receipt when that brings in outside content. Names and messages are kept as keyed hashes only, for 7 days.
Without a note, the message counts as outside content of an unknown source. When AirLock cannot record it, the message is held back (exit 2). Your own prompts always go through.

## `receipt seal`

Adds every waiting decision to the hash-chained ledger, signs the new head and prints the
head hash. Exit 1 means nothing was sealed, for example because the ledger was changed.

### Post-quantum signatures

On Node 24 and later, each seal has two signatures: ECDSA P-256 (ES256), and ML-DSA-65 (FIPS 204), the post-quantum one. Both
must verify. The seal covers the exact ledger lines, so the second signature also protects every receipt before it, and the hashes
of the policies and leases that those receipts name.

- **Older Node versions** have no ML-DSA. They seal with ES256 only, and say when they cannot check the second signature.
- `receipt verify` says on stderr what it found. `--require-pq` makes it exit 1 unless the newest seal has a valid ML-DSA-65
  signature that this Node could check. Older ledgers need no change: the next seal covers them.
- **AirLock 0.1.11 and earlier** still verify these seals. They check the ES256 signature only.
- Node calls its ML-DSA experimental, and AirLock's use of it is not a validated cryptographic module.

**Stronger setting.** Set `AIRLOCK_PQ=ML-DSA-87` where your agent runs, to seal with ML-DSA-87 and a SHA-384 of the ledger. AirLock then
seals with nothing weaker: without Node 24 it keeps the receipts and exits 1. With it set, `--require-pq` also refuses ML-DSA-65.

This is not a claim of CNSA 2.0 compliance. The ES256 signature stays, for older versions, and receipts still name policies and
leases by SHA-256. National security systems also need validated products.

### What a receipt proves

- Node has no Origin Private File System. `--ledger opfs` uses the browser ledger's code and record format
  over ordinary files in `AIRLOCK_STATE_DIR`.
- Each seal uses a new non-extractable key that ends with the process. Only the public key is kept.
- Changing a sealed entry, or its context record, breaks verification. Someone who controls the same OS account can still delete
  waiting receipts, or replace the whole folder, ledger and keys together. To detect that, keep the printed
  hash somewhere that account cannot write, let `receipt backup` do it, or copy the whole record to someone else with `audit`.

## `receipt anchor`

Proves, from outside your computer, when your receipts existed. It writes a small file with the ledger's fingerprint (a SHA-384 of
its exact lines) in `anchors/`, sends one hash, mixed with a random number, to the public OpenTimestamps calendars, which record it in a Bitcoin block
within a few hours. Run it again later to complete the proof. It sends only when you run it.

- **What it adds.** Sealed receipts show that nobody edited them, but whoever controls the account could replace the whole folder.
  Such a replacement can only be anchored with a new, later date, so it cannot pass for the older record.
- **What it does not.** It cannot show that a receipt was never written, or bring back one that was deleted. If the ledger and the
  proofs are both deleted, nothing here shows it: keep a copy of `anchors/` somewhere else.
- **Checking.** `--check` compares the ledger with every anchor, offline, and names the Bitcoin block. AirLock does not ask Bitcoin
  whether that block has that Merkle root. Any OpenTimestamps client does: `ots verify airlock-receipts-<n>.txt.ots`.
- The proof rests on SHA-256 and Bitcoin, not on a signature, so it does not depend on ECDSA or ML-DSA.
- `AIRLOCK_CALENDARS` replaces the public calendars, for example with one your organization runs. The calendars see your IP address.

## `receipt backup`

`--folder <path>` saves the ledger's fingerprint in that folder after every seal: one line with the time, the number of
receipts and the hash, and nothing about what your agents did. Before each save it checks that the ledger still contains
the last saved fingerprint. If not, it saves nothing more, writes a notice in the folder, and the receipts page shows it.
After you have looked, running the command again starts a new file and keeps the old one.

A problem with the folder never stops a seal. The backup sends nothing: if the folder is synced, your sync app does that.

**The folder decides what this is worth.** Someone who controls your account can edit a plain local folder too, or switch the
backup off. Use one that keeps old versions or that someone else controls, and look now and then that new lines still arrive.

## `approve` and `web`

After outside content, a refusal of a command, an edit, a post or a web address ends with a code. So does a command that is held because it can destroy work. A person can let that one call through:

```sh
airlock approve 4f2a1c9e                 # this exact call, once, within 10 minutes
airlock approve 4f2a1c9e --edits 15      # or: file edits in this project, for 15 minutes (60 at most)
airlock approve revoke                   # take back everything still open
```

It shows the whole call and asks for the code again. The agent then has to repeat the call without any change.

- **The session stays marked.** The next call is refused again, and the receipt names the code. `receipt replay` says that the policy refused the call.
- **`--edits`** covers editing tools that name one file inside the project folder. Not shell commands, not files or folders whose name
  starts with a dot, and not `AGENTS.md`, `CLAUDE.md` and the like. Read the changes before you run anything.
- **Never covered:** payments, customer records, tools without a rule, calls that carry other restricted data, a limit on a helper agent, and AirLock itself.
- A refused call is kept with its arguments in `asks/` for about an hour, until the next seal after that, so that you can read it.

### `passkey`

`airlock trust <code>` goes further: for the rest of that session, at most 12 hours, what it read from the sites and services in the list no longer
stops commands and edits. A refusal offers it only when AirLock can name every source. Know what you give up: **whoever can write on a site you trust can
then give your agent instructions that AirLock does not stop.** On github.com, that is everyone.

- Reading anything else marks the session again, also when a click in Claude in Chrome or Playwright leads there. AirLock takes the open page from the
  browser's own answer. That needs the hook that runs after a tool, so browsers can be trusted in Claude Code and Codex only.
- It never covers a web search, whose results anyone can write, or a command whose addresses AirLock cannot read. A site also answers for the
  redirects it sends and for what it shows from others inside its pages.
- Commands that can destroy work still wait for you, and AirLock itself stays out of reach. `approve revoke` ends all trust in sessions.
- **`trust`**, alone (since 0.1.22), opens one page where you tick the sites and projects you trust. One passkey signature covers exactly that, for 30 days (`--days`, at most 90).
- **`trust site docs.example.com`**, run in a project's folder, stops asking about one website in that project for 30 days (`--days`, at most 90). It takes
  a passkey. If that site is broken into, its text can instruct your agent there, so use it for your own site or an owner you trust. AirLock refuses well-known places where strangers write, such as
  GitHub, npm, mail, chat and search, and every connected service. That list can't be complete: a comment field on your own blog counts too.
- **Official documentation** (since 0.1.24) is read without a lock from the start: a fixed list, such as nodejs.org, docs.python.org and docs.github.com. Sites with
  forums or answers from readers are not on it, and the parts where visitors share code still lock. So does text there that looks like instructions to your agent.
  If one of these sites is broken into, its text can instruct your agent. `trust list` says whether this is on, and `trust docs off` switches it off everywhere.
  With it off, `trust docs` covers the list in one project, with one passkey.
- **`trust service context7`** (since 0.1.21) covers Context7 in one project. Anyone can add a library there and write its text, so this is a real choice.
- **Your own repository** (since 0.1.21) needs no trust: when a project's remote is on GitHub, `curl` or `gh api` may read its commits, tags, releases, main
  branch and `actions/runs?event=push` without a lock, if the address is written out in full. Issues, pull requests, comments, other branches and
  any other repository still lock the session, and so does a repository that was only cloned.
- **`trust github <owner>`** (since 0.1.21) allows those same pages for one owner in one project, with a passkey. Use it when your project has no remote
  on GitHub, or for an owner you rely on. What strangers can write there still locks the session.
- A receipt records that you trusted, and what. Later commands in that session have ordinary receipts.

Since 0.1.24, `approve`, `trust`, `service rule`, `web allow`, `pin approve`, `session reset`, and adding or removing a passkey always need a signature from one of
your passkeys. Before that, a person without a passkey typed a code, and a program could do that too. Your first approval makes a passkey, or make one now with
`airlock passkey add laptop`. These commands also refuse a terminal that an agent started, where the agent leaves a mark that says so.

- **What is signed:** the session, a keyed hash of the tool and its exact arguments, the code, the end time and a random value. For `--edits`, the
  project folder in place of the call. You have two minutes, and the passkey has to check your PIN, face or finger.
- **Where it is checked:** when you approve, and again by `gate` when the approval is used. `gate` accepts each signature for one call only.
- **The page** listens on `localhost`, port 47615, only while it waits. If another program has the port, nothing is approved. `AIRLOCK_PASSKEY_PORT`
  changes it, and the hooks need the same value.
- **The receipt** has the passkey's RFC 7638 thumbprint in `approval.passkey`. `airlock passkey list` shows the first 16 characters of each.
- **What is kept:** only the public half, in `passkeys.json`. If that file is damaged, AirLock refuses calls that need an approval.
  Since 0.1.24, `passkeys-seen.json` notes which list AirLock wrote last, so a list that is deleted, emptied or replaced is refused as well.
- **Lock the list:** a program that knows AirLock's files can still replace that file and the note together, unless you lock it. Run `airlock passkey lock`, sign the list with
  a passkey, then run the command it prints as an administrator. From then on only the administrator's copy counts. It is in
  `C:\Program Files\AirLock passkeys`, `/etc/airlock-passkeys` or `/Library/Application Support/AirLock passkeys`. Later changes to the list need an administrator too.
- **Limit:** the lock protects who can approve. It does not protect AirLock's other files or your agent's settings, and it does not
  help when your agent itself runs as an administrator. See [Known limits](../../SECURITY.md#known-limits).

### If your list of passkeys is gone

AirLock says so when `passkeys.json` is missing, or when something other than AirLock changed it. Until that is solved nothing can be approved, and ordinary work goes on.

1. **Find out why.** If you did not change it yourself, look at what your agent did last in its own history, and check your receipts with `airlock receipt verify --ledger opfs`.
2. **Put the file back** from a backup into AirLock's folder (`~/.airlock`), if you have one. Everything works again.
3. **Or start again.** In a terminal of your own, delete `passkeys.json` and `passkeys-seen.json` from that folder, then run `airlock passkey add laptop`. Pair your phone again
   with `airlock phone`. Sites and calls that the old passkeys signed no longer count.

`airlock web allow docs.python.org` lets every session open any address on that host, also after outside content. The host sees whatever is in the
address, so allow only one whose owner may see what your agent has read.

## `audit`

Copies the sealed ledger to a collector that someone else runs, such as your company, after every seal. The collector checks the
chain and answers with a signature made with **its** key, which is never on your computer. So a replaced ledger is noticed, and the real one still exists.

```sh
airlock audit connect https://audit.example.com --key collector.jwk --token-file ~/.config/airlock-token
airlock audit status
```

- `--device-key` also signs each batch with an SSH key, which can be on a security key or in a TPM, so the collector knows which computer sent
  it. Use one that needs no touch: AirLock signs after every turn.
- **What is sent:** the ledger as it is. It names tools, agents, models and decisions. It holds no arguments and no output.
- A collector that is away never stops a call or a seal. The next seal sends what is missing.
- **What it cannot show:** a receipt that was never sent. Someone who controls the account can switch this off, so the collector has to watch for silence.
- This package has no collector. [AUDIT-COLLECTOR-v1.md](../../AUDIT-COLLECTOR-v1.md) says what one must do.

## `receipt replay` and `policy check`

`receipt replay` decides a past call again with the policy and tool map that decided it. Exit 0 means the same result, 3 that it
cannot tell. `policy check` runs the policy on a fixed set of 86,400 inputs. See
[Why was this allowed or refused?](../mcp/README.md#why-was-this-allowed-or-refused).

## `service`, `lease` and `pin`

- `service` adds or removes AirLock's rules for a [connected service](../mcp/README.md#connected-services). They also hold when you
  connected the service on claude.ai. If your agent calls the server something else, name it: `service add firecrawl --as my-server`.
- `service rule mcp__myserver__mytool change` adds a rule for one tool of a server AirLock doesn't know. You say what the tool does:
  `lookup`, `outside` or `change`, as in [that table](../mcp/README.md#connected-services). `none` takes the rule away. AirLock can't check what the
  tool really does, so only a person can add one, in a terminal or with a passkey.
- Since 0.1.17, `service found` lists the MCP servers your agents already have, and `service add --found` adds the rules for all that AirLock knows.
- Since 0.1.17, `service add` also knows three developer tools that run on your computer: Open Policy Agent (`opa`), Serena (`serena`) and Git (`git`).
  They need no account. After outside content, OPA can still check and format a policy, but not evaluate one, because a policy can open
  web addresses. All of Git's tools stop then: use `git status`, `git diff` and `git log` in the shell, which AirLock still allows.
- `lease` gives one type of helper agent less than the agent that starts it, in
  [Claude Code only](../mcp/README.md#limit-helper-agents-claude-code).
- `pin` holds back an MCP server's tools until you have
  [approved what it says about them](../mcp/README.md#pin-what-a-server-says-about-its-tools).

## `commit`

`commit sign` signs a short summary of your receipts for one Git commit, with your own SSH key, and labels each changed file covered,
changed during a command, partly covered or unknown. `commit verify` checks it, for example in CI. With `--in-toto`,
the summary is an in-toto statement that other verifiers accept. Both, the GitHub workflow and what the summary cannot prove are described in the
[airlock-mcp README](../mcp/README.md#check-the-record-before-a-merge).
