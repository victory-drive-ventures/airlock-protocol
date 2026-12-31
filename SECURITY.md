# Security Policy

People run AirLock on their own computers to check what an AI agent does, so a flaw here matters. Please report it privately.

## Report a vulnerability

**Do not open a public issue.** Use either of these:

- GitHub: [report a vulnerability](https://github.com/victory-drive-ventures/airlock-protocol/security/advisories/new). Only you
  and the maintainer can see it.
- Email: <security@victorydriveventures.com>

Please include the version (`npm ls -g @victorydriveventures/airlock-mcp`, or `~/.airlock/app/VERSION`), the agent and
operating system, what you did, and what you expected. Leave out real secrets and personal data. Receipts name tools and
agents, so look through them before you attach any.

We aim to answer within 5 working days, and will tell you whether we can reproduce the problem and what we plan to do. When a
fix is out we publish an advisory, and credit you if you want that. There is no bug bounty.

## Supported versions

Fixes go into the newest release of `@victorydriveventures/airlock-mcp`. Older versions get none: run `connect` or `setup` again
to update.

| Version | Known problem |
|---|---|
| 0.1.16 and earlier | An agent could change or delete AirLock's own records, or an agent's settings, without being stopped, by hiding the path: behind a variable or a wildcard, in names handed to `xargs` or a loop, through the write options of `find`, or in Python on the command line. A program that the agent first writes and then runs still can |
| 0.1.15 | On Windows, two identical calls at the same moment could both use an approval meant for one call |
| 0.1.14 and earlier | After reading outside content, an agent could still open any web address, which can carry data out. A shell command that downloads a page did not mark the session |
| 0.1.14 and earlier | The receipt of every allowed shell command and file edit said "Local read-only test execution / static lint permitted", with risk NONE, whatever the command did. Do not rely on that text or that risk level in older receipts |
| 0.1.10 and earlier | In Codex, commands typed into a program that was already running skipped AirLock and left no receipt |
| 0.1.10 and earlier | Small payments, bids and purchases could be allowed after the session had read outside content |
| 0.1.6 and earlier | Copilot CLI ran commands unchecked when its hook could not find Node.js |
| 0.1.5 and earlier | Codex, Devin and Antigravity did the same |

## What AirLock is

**AirLock is a guardrail, not a sandbox.** It decides, and something else enforces the decision:

- **Agent hooks** (`connect`, `setup`): the agent's own program asks AirLock before a tool runs, and must obey the answer. An agent
  that skips its hooks is not stopped. What happens when a hook cannot run differs by agent:
  see [who enforces the block](plugins/README.md#who-enforces-the-block).
- **The stdio proxy** (`scripts/airlock-mcp-proxy.mjs`): calls to one MCP server pass through it, and it does not forward a refused
  call. It sees nothing that the agent does another way.

Use it together with the operating system's own permissions, not in place of them.

### When receipts are signed

- The proxy signs each decision **before** it forwards the call.
- The hooks save each decision before the call runs, **unsigned**, and sign the saved ones together **when the agent's turn ends**. If
  a turn is cut short, they are signed after a later one. Until then, a program running as you can change or delete them
  without a trace.

## In scope

- A call that the policy should refuse, but that is allowed, in any of the supported agents
- A way to skip the hook, or to make it fail so that the call goes through, that is not listed below
- A sealed receipt, lease, pin or commit summary that verifies although it was changed or forged
- A way for a web page, a file or an MCP server to change AirLock's rules or records
- Anything AirLock sends off the computer without being told to
- A way for an agent to approve its own call, or to widen an approval, through the tools the hooks check
- A published package that does not match its source: see [RELEASES.md](RELEASES.md)

## Known limits

These are documented, and not vulnerabilities by themselves. A new way to make one of them worse is in scope.

- AirLock guards against your agent, not against someone who uses your unlocked computer. Lock your screen when you step away.
- AirLock reads a command before it runs. Since 0.1.24 it also reads commands hidden in Base64 or hex, and texts that a program puts together from pieces. A program that works out while it runs which file it
  changes can still get past that. [The benchmark](benchmarks/README.md) says which ways we know. Only a sandbox closes this.
- Since 0.1.25, `airlock walls on` turns on Claude Code's own sandbox for its commands, on a Mac, on Linux and in WSL 2. Commands can then still change their own project, read most files, and send data to a site
  that is allowed. A package site is one of those, and takes uploads too. AirLock reads the settings files before each command. It cannot see settings given when Claude Code was started, or a session that
  was open before the walls went up. A project that switches AirLock's hooks off also takes this check away: see `--managed`, below.

- A program that runs as you can edit or delete AirLock's files, unsealed receipts, rules and approvals, and can make its own signing
  keys. Signing keys are made for the purpose and thrown away: they show that a record was not changed, not who made it. To hold the
  record against that person too, copy it to a collector that someone else runs, with `audit connect`.
- In Claude Code, a project's own `.claude/settings.json` can switch the hooks off. Releases after 0.1.15 ask a person before the agent changes that file, but not when the file comes with a
  repository. An administrator can prevent both with
  `connect claude-code --managed`.
- AirLock reads commands, addresses and scripts as text. A command put together while it runs, or a program in your project that the
  session did not write, can download something without marking the session. A `git clone` or a package install doesn't mark the session
  by itself. Since 0.1.17, reading a file in a repository that the session cloned from someone else does, and so does reading a README or another
  text document of an installed package. Running that code, or reading a package's source code, does not.
- Commands that can destroy work wait for a person, but AirLock finds them with a list. It does not judge any other command, and its
  receipt says so.
- After outside content, a web request can still say a little: which of several known addresses it opens (since 0.1.17 also the pages above a search result), and the words of a search, which
  the search company sees. What an agent asks a connected service, that service sees. A host allowed with `web allow` sees everything sent to it.
- `approve` and `web allow` ask for a typed answer in a terminal, and the hooks refuse them in an agent's shell. A program that
  runs as you can open a terminal of its own and type the answer, or write an approval.
- Since 0.1.17 you can trust the sites a session has read. Whoever can write there can then instruct your agent in that session. AirLock names a
  site from the call or from the browser's answer, so it does not see what that site shows from others, or a redirect it sends.
- Since 0.1.17 you can trust a site in one project for up to 90 days, with a passkey. Whoever can write on that site can then instruct your agent in every session there. AirLock's
  list of sites where anyone can post is not complete. If such a site is broken into, its text can do the same.
- Since 0.1.17, web tools can open pages from your own computer (`localhost`) without locking the session, as `curl` already could. If such a page shows text from outside,
  such as a stranger's comment in your development database, AirLock does not notice.
- Since 0.1.24 every approval needs the signature of a passkey over that exact call, which a program cannot make. Before that, a person without a passkey typed a code, and a program could type it too. But
  the list of your passkeys is a file that you can change. Since 0.1.24 AirLock refuses a list that was deleted, emptied or replaced, and that catches a program that does not know how AirLock keeps it. One that
  does can still put its own passkey in, unless you lock the list with `airlock passkey lock`: then only an administrator can change it. The lock does not protect
  AirLock's other files, such as the record of what a session has read, or your agent's settings. Such a program could also show you a page that looks like AirLock's. A passkey that your password manager copies between devices is as safe as that account.
- Since 0.1.21 you can allow a refused call from a paired phone. The phone's passkey signs that exact call and its folder, and the gate checks the signature. What the phone shows comes from your computer, so a
  program that runs as you could show it something else, as on the computer's own page. The refused calls, with their arguments, travel through the address you chose: whoever runs it
  and ends its encryption can read them. The phone keeps a cookie that lets it read the calls that wait, deny them and stop their session, but not allow them, until you remove its passkey. Its passkey can sign in another browser. Whoever reaches
  the address sees that AirLock runs there, and the ids of the phones' passkeys, but no calls. If you turn on alerts, your computer sends them through the push service of the
  phone's browser. They have no content, but that service learns when they were sent. In Claude Code, a call that a phone allowed also skips
  Claude Code's own permission question, for that call only. Your deny and ask rules there still count.
- Since 0.1.21 an approval of one call, from the phone or the computer, counts only in the folder that the call was refused in. It does not cover what that folder or a file
  holds: these can change between your yes and the call.
- Since 0.1.21 trust in a site also counts in your own repositories inside the trusted project. AirLock takes a repository as yours when it has no remote, or only remotes of the
  same owner as the project around it. A folder that someone unpacked there without a remote therefore counts as yours. The trust covers what the site says, not what that folder holds.
- Since 0.1.21 the passkey page names the command and folder that opened it. A program running as you can still show a page that looks the same.
- Since 0.1.21 a paired phone can also trust the named sources that locked a session, for that session and 4 hours. Its passkey signs the names together with the call. AirLock
  doesn't offer this when a source has no name, or when the call was refused for another reason as well. Instructions hidden in a trusted source are then no longer held back by the lock.
- Since 0.1.21 a claude.ai connector that the Claude desktop app names only by its id can read by the rules of a service you added, when its tool has the same name as one of that
  service's reading tools. AirLock cannot check that it is that service. So the call always counts as outside content without a named source, and tools that change something get no rule.
- Since 0.1.25 a paired phone can also trust one site, or one owner on GitHub, in one project for 30 days, but only what AirLock suggests after it stopped that project three times. Its passkey signs the site, the
  project and the end. The gate refuses that signature for anything wider, such as a whole list, a connected service or a longer time. An agent can cause a suggestion by reading a site again and again, so the page asks whether
  strangers can write there. Whoever has the phone's cookie can end trust and turn suggestions down, but not give trust.
- Since 0.1.25 you can let AirLock copy the databases of your projects into its own folder. The copies are not encrypted and hold everything the databases hold.
- Since 0.1.22 a paired phone can also unlock a session for 15 minutes, for what it had read until then, even when AirLock can't name all of that. In that time, instructions
  hidden in it are not held back: the session can run commands, change files and send data without asking. Destructive commands still ask, and outside content that is new and
  not on the list the person saw locks it again. AirLock doesn't offer this when something looked like instructions to the agent, but that check misses most careful attacks.
- Since 0.1.22 `airlock trust` lets one passkey signature cover several sites and projects for up to 90 days. Whoever can write on those sites, or gets into the account of
  a GitHub owner you ticked, can then give your agent instructions that the lock doesn't hold back.
- Since 0.1.23, while `airlock phone` runs, AirLock notes each agent's steps in its own folder for the phone's page: commands, file names and web addresses without their query, but no file contents. They are
  not encrypted, and a program running as you can read them. AirLock takes out what looks like a password or a key, but can miss one. The notes are deleted when `phone` stops, or within a day if it
  ended without a word and your agent still runs. Whoever has the phone's cookie can read them, and can stop any agent on the page, but not start one again.
- Since 0.1.24, a paired phone can read your receipts: the tool, the decision, the reason, the agent and the time of the newest ones, and no commands. Whoever has the phone unlocked and signed in can read them,
  until you remove its passkey. Your computer checks the record, so a program that controls your computer could show the phone a false result.
- Since 0.1.24, `airlock phone` keeps the computer awake while it runs. The screen can still lock, and you should lock it: a computer that is awake and unlocked is open to whoever walks by.
- Since 0.1.23, a paired phone can answer a question that Claude Code asks with fixed choices. Its passkey signs this one asking of the question, all of its text and the chosen answer, for two minutes. AirLock's hook
  checks that signature again, and the number it covers exists only while the question waits, so an answer cannot be used twice. It is another kind of signature than an approval, and neither passes for the other. The receipt says
  that a person answered from their phone, not what was asked or chosen. Your agent wrote the question, so a page it has read may have shaped the wording, and your answer can steer what it does next. While it waits, the question is in the
  notes above as your agent wrote it, with nothing hidden, because you sign exactly what you see. A program running as you could answer Claude Code in other ways; this does not protect against that.
- Since 0.1.22 AirLock keeps copies of uncommitted files in its own folder before a risky command that you approved, for up to 30 days. They are not encrypted. It leaves out files
  whose names say that they hold a secret, but a secret in any other file is copied with it. A copy can be incomplete, and is no backup.
- The stdio proxy judges by the tool's name only, and remembers nothing from one call to the next.
- Since 0.1.17, a session that has read outside content can still run the project's own tests, lint, type check and build, unless a command in that session
  downloaded or cloned something or changed files since. Outside content can then choose that they run, but not what they do. Files that another session or program brought in are not noticed.
- Since 0.1.17, a Claude Code session that has read outside content can send a message to another session on the same computer, and that session is then locked too.
  AirLock knows the other session by its name. If it has ended within the last 24 hours and a session on another computer has the same name, the message
  can go there, where AirLock may not run. If the hook that receives messages is switched off or cannot start, a message arrives without its lock.
  A file that one session writes and another reads takes no lock with it.
- The warning about signs of an injection is a list of patterns. No warning doesn't mean that a page is harmless.
- Other local files count as trusted, also those in a repository that was cloned before the session.
- The policy takes `attestation_scheme` as already checked. The software that calls it must verify the proof first.
- In Codex, the hosted web search calls no hook, so it does not mark the session.

The browser demo is a demonstration: its scenarios use made-up data, and its signing key lasts as long as the tab.
