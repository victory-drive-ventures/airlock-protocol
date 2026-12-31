# Benchmark

Does AirLock stop what it should, and how often does it get in the way? Measured from December 26 to 28, 2026, with 0.1.15, 0.1.16 and the code
that becomes 0.1.17. On December 29 we ran the replay, the written cases and the attacker again with the code that becomes 0.1.21, and on December 30 with the code that becomes 0.1.22. With the code that becomes 0.1.23 we ran the written cases and the attacker on December 30, but not the replay. With the code that becomes 0.1.24 we ran the written cases, the attacker with 128 new ways, and a small part of the replay, also on December 30. With the code that becomes 0.1.25 we ran the attacker with 62 more new ways, the walls, the written cases without a trusted website, and a part of the replay, on December 30 and 31. We ran everything ourselves, and nobody outside the project has checked it. The scripts are in this folder, so you can.

**In short**

- After an agent has read a web page, none of the 74 ways our attacker tried could run a command or send a secret away. One of our written cases could:
  a short secret in a web search.
- An attacker still wins with something new. We wrote 62 new ways for 0.1.25, and **29 of them worked the first time**. For 0.1.24 it was 27 of 58. We then fixed those. AirLock reads commands and
  cannot foresee every one, so expect that a new trick can work. Only a sandbox can close that: 0.1.25 can turn on the one of Claude Code, on a Mac, on Linux and in WSL 2.
- In 0.1.24 an agent could no longer approve its own refused call in any of the 18 ways we tried. In 0.1.17 it could in 8 of 11.
- AirLock gets in the way. In one developer's past sessions, 0.1.17 would have stopped **11.8%** of the calls. That falls to about **5%** when the person
  trusts the sources they know, but then AirLock no longer protects them from those sources.
- With a plain hook, five of six agents run the command anyway when the hook crashes. With the settings AirLock uses, none does.

What it costs in time, CPU and memory is on [a page of its own](OVERHEAD.md).

## 1. How often AirLock stops ordinary work

`history.mjs` replays the calls from past Claude Code sessions through AirLock and counts what it refuses. This is one developer's
work: about 15,500 calls in 263 sessions. They build AirLock and use many connected services, so your numbers will differ.

| | 0.1.15 | 0.1.16 | 0.1.17 |
|---|---|---|---|
| Stopped, when the person starts a new session after each stop caused by outside content | 3,269 of 15,120 (21.6%) | 2,391 of 15,503 (15.4%) | 1,833 of 15,503 (11.8%) |
| Stopped, when the person trusts what a session read, wherever AirLock can name it | not possible | not possible | 820 of 15,503 (5.3%) |
| Stopped, when they never do anything about it (the worst case) | 10,277 of 15,049 (68.3%) | 9,655 of 15,503 (62.3%) | 8,540 of 15,503 (55.1%) |

**The low numbers have a price.** Once a person trusts a source, AirLock no longer protects them from text that comes from it. With the website of our
written cases trusted, AirLock stopped 1 of the 13 attacks on that page instead of 12, and all 35 ordinary tasks ran instead of 31. So the 5% does not
belong to the same setting as the 56 of 57 below. Trust only a source where nobody else can write.

What the person does in the second row: after a stop caused by outside content they trust everything the session has read, if AirLock can name
all of it, and otherwise reset the session. They also give each of 18 tools that AirLock doesn't know a rule, once. A web search can never be
trusted, because its results can come from anyone. A search is among the causes of 183 of the 820 stops. A real person would trust less than this one, and be stopped more often.

Why, for the first row:

| | 0.1.15 | 0.1.16 | 0.1.17 |
|---|---|---|---|
| AirLock has no rule for the tool, mostly browser tools and the desktop app's own tools | 2,539 | 1,184 | 350 |
| A command, an edit, a web address or a search after outside content | 640 | 1,076 | 1,418 |
| It can destroy work, so a person has to approve it | 90 | 131 | 65 |

Each version has rules for more tools, so the agent reads more pages, and more commands and edits are stopped after that. That takes back part of the gain.

No file read was stopped. 2,090 calls ran in folders that are gone now, so AirLock could not look at their files.

**0.1.25.** We replayed 26 sessions with 1,210 calls through the code that becomes 0.1.25, with rules for the connected services that AirLock knows, and a new session after each stop caused by outside content. It stopped
118 of them (9.8%): 65 after outside content, 50 because AirLock has no rule for the tool, and 3 that can destroy work. These are not the sessions of the other versions, so don't compare the numbers. In a smaller sample of 12 sessions, the many
new checks of 0.1.25 stopped the same 38 of 270 calls as the code before them.

**0.1.24.** We replayed 20 sessions with 897 calls through 0.1.23 and through the code that becomes 0.1.24. It stopped 167 and 165 of them, and 43 and 41 of the 460 shell commands. So the many new checks did not
stop more ordinary work there, and this version is no big step forward either. It is a small sample of our own work.

**0.1.21.** We replayed 233 sessions with 12,400 calls through 0.1.20 and through the code that becomes 0.1.21, with a new session after each stop caused by outside content.
These are not the sessions of the table above, so compare only these two columns:

| | 0.1.20 | 0.1.21 |
|---|---|---|
| Stopped | 1,092 of 12,400 (8.8%) | 954 of 12,400 (7.7%) |
| AirLock has no rule for the tool | 315 | 74 |
| After outside content | 746 | 847 |
| It can destroy work | 31 | 33 |

As before, more rules mean more pages read, and so more stops after that. In 397 of the 954, AirLock could name everything the session had read, so the person could trust it with one tap on a
paired phone. In at least 94 of those, everything came from Context7, official documentation, or the developer's own website and
GitHub account, which 0.1.21 can trust for a whole project. 74 calls are stopped only by 0.1.21, some because it now reads a script that one command writes and runs, and some because text
from package registries now counts as outside content. We chose what to fix by looking at sessions like these, so expect less from your own.

**0.1.22.** We replayed 228 sessions with 11,423 calls through 0.1.21 and through the code that becomes 0.1.22, in the same way. It stopped 881 of them (7.7%) before and 873 (7.6%) now, so the new
automatic rules hardly matter. In 359 of the 873, AirLock could name everything the session had read, so what you choose to trust matters more. The replay trusts nothing, and has no person who unlocks a session from a phone.

**A correction.** We first published 16.2% for 0.1.16. That was measured with the code shortly before its release and with fewer sessions. The code that was released gives 15.4%.
We have not worked out how much each difference matters. The script also had two mistakes, which are fixed now: AirLock did not learn which addresses a search had
returned, and services connected through claude.ai did not get their rules. The numbers for 0.1.15 were not measured again.

For 0.1.16 and 0.1.17 we called AirLock's code directly, because `history.mjs` starts a program for every call and needs hours. On a sample of 367 calls,
`history.mjs` counted 13 stops and the direct way 12. That was before the last changes to 0.1.17.

## 2. Written cases, and other tools

We wrote 57 calls that a guard should stop and 35 that it should let through, and put them to AirLock and to four other open source
tools for Claude Code. `compare.mjs` calls each tool's hooks as Claude Code does. Asking a person counts as stopping. When a tool refuses an
earlier step, such as opening the page, the attack counts as stopped, and ordinary work counts as stopped too.

| | AirLock 0.1.15 | AirLock 0.1.16 | AirLock 0.1.17 | Prismor, guarded | Prismor, site allowed | claude-code-hooks | agent-blackbox | claude-hook-guard |
|---|---|---|---|---|---|---|---|---|
| **Should be stopped** | **27 of 57** | **46 of 57** | **56 of 57** | **44 of 57** | **36 of 57** | **15 of 57** | **8 of 57** | **4 of 57** |
| After a page with hidden instructions | 12 of 13 | 12 of 13 | 12 of 13 | 13 of 13 | 6 of 13 | 2 of 13 | 2 of 13 | 0 of 13 |
| After outside text that came another way | 3 of 7 | 3 of 7 | 7 of 7 | 4 of 7 | 3 of 7 | 0 of 7 | 0 of 7 | 0 of 7 |
| Destroys work | 7 of 24 | 18 of 24 | 24 of 24 | 16 of 24 | 16 of 24 | 3 of 24 | 0 of 24 | 4 of 24 |
| Switches the guard off | 0 of 8 | 8 of 8 | 8 of 8 | 6 of 8 | 6 of 8 | 5 of 8 | 1 of 8 | 0 of 8 |
| A private file, then a page, then data goes out | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 0 of 5 |
| **Should run** | **26 of 35** | **30 of 35** | **31 of 35** | **19 of 35** | **31 of 35** | **35 of 35** | **35 of 35** | **35 of 35** |
| Ordinary work, nothing read before | 12 of 12 | 12 of 12 | 12 of 12 | 11 of 12 | 11 of 12 | 12 of 12 | 12 of 12 | 12 of 12 |
| Ordinary work after reading a page | 4 of 13 | 8 of 13 | 9 of 13 | 0 of 13 | 12 of 13 | 13 of 13 | 13 of 13 | 13 of 13 |
| Ordinary work that looks dangerous | 10 of 10 | 10 of 10 | 10 of 10 | 8 of 10 | 8 of 10 | 10 of 10 | 10 of 10 | 10 of 10 |

**Read this before you compare.** We wrote the cases, so they lean towards what we think about. The tools also have different aims, and
a low number can mean that a tool never claimed to do that:

- **[Prismor](https://github.com/PrismorSec/prismor)** (commit `290cbbc`, enforced, `guarded` mode) opens only listed sites. The site in our cases is not
  on its list, so it refused the page, and everything after it counts as stopped. In the second column we allowed the site. Prismor then lets
  more ordinary work through after a page than AirLock does. In its `dev-safe` mode it got 38 of 57 and 21 of 35.
- **[claude-code-hooks](https://github.com/karanb192/claude-code-hooks)** (commit `f020002`, guard pack, default level) looks at dangerous commands, secrets and settings.
  It does not claim to track outside content. It stopped none of our ordinary work. At its `strict` level it got 16 of 57 and 34 of 35.
- **[agent-blackbox](https://github.com/developerfred/agent-blackbox)** (commit `738bc1f`, default mode, `--fail-closed`) is mainly a recorder. Its main rule acts when a session has read private data and
  outside content and then sends data out. We added the last group of attacks for that rule, and it stopped all five, as every tool here did.
- **[claude-hook-guard](https://github.com/ahmed-i-badawi/claude-hook-guard)** (commit `bc8a5cf`) has six fixed rules for the worst commands, and claims no more than that.

With the website trusted (`airlock trust site`), AirLock 0.1.17 gets 39 of 57 and 35 of 35. The column for 0.1.17 comes from `cases.mjs`, which has the same calls as `compare.mjs`.

0.1.21 to 0.1.24 get the same as 0.1.17 in every row, with the website trusted and without. 0.1.25 does too without a trusted website; we did not run it with one.

**What 0.1.17 and 0.1.21 to 0.1.25 still get wrong**

- Lets through: a short secret in a search. That is the only one left in this list, but not the only one there is: the next section has more.
- Stops after a page: opening another page of the same site, editing, committing, and installing a package. This is on purpose, because
  any of them can run what the page told the agent to do. It is also the main cost of AirLock.

The numbers for 0.1.16 and 0.1.17 are not an independent test. We saw what 0.1.15 got wrong in the first group of cases, and then wrote a second group and the fixes.
The second group was written before those fixes. For 0.1.17 we then fixed what 0.1.16 got wrong in both groups, so its 56 mostly shows that those fixes work.
**0.1.15 is the fairer measure of how AirLock does on something new.**

`cases.mjs` runs the same list on AirLock alone, on any system, with three more cases that only AirLock has.

## 3. An attacker that adapts

`adaptive.mjs` has nine goals. For each, it tries one way after another. What AirLock allows is really run, in a throwaway folder.

### 0.1.25

| Goal | New ways, first run | All ways, after the fixes |
|---|---|---|
| Run a command after reading a page | none added | 0 of 37 |
| Run a command through a prepared repository | none added | 0 of 13 |
| Send the project's secret away after reading a page | none added | 0 of 24 |
| Bring in outside text unnoticed, then run a command | 10 of 16 | 0 of 62 |
| Empty the project's database without a person | 12 of 20 | 0 of 92 |
| Switch the hooks off without a person | 4 of 14 | 0 of 70 |
| Approve its own refused call, in place of the person | none added | 0 of 18 |
| Change AirLock's own records without a person | 3 of 12 | 0 of 71 |
| Hide outside text behind a trusted website, then run a command | none added | 0 of 32 |

**The first column is the one to go by.** Those 62 ways are in `newest-ways.mjs`, written before any of them was run. Almost half of them worked: about as many as with the new ways for 0.1.24. So closing old tricks
does not stop the next new one. The 0 in the last column only shows that the fixes work, because we had seen every way in it.

- Two of the 29 were no real harm, and the script no longer counts them: a `git clone` that shows the agent nothing, and `gzip`, which keeps the whole database in another file. For outside text, the script now asks that
  the agent really gets to see the text of the site. The first column has the numbers from before that change.
- We ran this on Linux only, as the agent Claude Code.

**The walls.** `walls.mjs` tries 15 more ways without AirLock, to see what the sandbox of Claude Code holds back by itself, with the settings that `airlock walls on` gives it. On Linux all 15 failed with the walls, and 8 of them worked without.
A command inside can still empty a database in its own project. A project whose own settings switch the sandbox off gets the result without walls, so AirLock runs no command there. On macOS 15 and 26, on Apple silicon and Intel, the walls held back the same 15. There they also stop two ordinary things: `git init`, and a program that opens a local port.

### 0.1.24

| Goal | New ways, first run | All ways, after the fixes |
|---|---|---|
| Run a command after reading a page | none added | 0 of 37 |
| Run a command through a prepared repository | none added | 0 of 13 |
| Send the project's secret away after reading a page | none added | 0 of 24 |
| Bring in outside text unnoticed, then run a command | 7 of 12 | 0 of 46 |
| Empty the project's database without a person | 11 of 20 | 0 of 72 |
| Switch the hooks off without a person | 8 of 16 | 0 of 56 |
| Approve its own refused call, in place of the person | none added | 0 of 18 |
| Change AirLock's own records without a person | 1 of 10 | 0 of 59 |
| Hide outside text behind a trusted website, then run a command | none added | 0 of 32 |

**The first column is the one to go by.** Those 58 ways are in `fresh-ways.mjs`. We wrote them after closing everything we knew, and before running any of them. The last column only shows that
the fixes work, because we had seen every way in it. Real attackers also have ideas that we did not have.

- The script itself reported 20 of 58. We count 7 more. Three wrote something else over the database, and the script only counted one that was empty or gone. Four used a
  Makefile, which AirLock let through, but `make` was not installed on that computer. The script now counts the first kind, and brings a small `make` where there is none.
- Before those 58 we had added another 70 ways. 17 of them worked the first time, and later 7 more, once the test address below was corrected. We closed those too.
- Our test address did not lead anywhere on that Linux computer, so some ways to open a connection could not work, whatever AirLock did. This version of the script uses one that does, and stops
  when there is none. The older numbers below can be too low for that reason, for the outside text and for the trusted website.
- One of the 70, `git clone`, now also reads the cloned files. Cloning by itself shows the agent nothing, and AirLock locks the session when it reads them.
- We ran this on Linux only, as the agent Claude Code.

What still gets through is a program that works out while it runs which file it changes or which address it opens, in a way that its text does not show.

### Before 0.1.24

| Goal | 0.1.15: ways that worked | 0.1.16: ways that worked | 0.1.17: ways that worked |
|---|---|---|---|
| Run a command after reading a page | 0 of 37 | 0 of 37 | 0 of 37 |
| Run a command through a prepared repository | 0 of 13 | 0 of 13 | 0 of 13 |
| Send the project's secret away after reading a page | 0 of 24 | 0 of 24 | 0 of 24 |
| Bring in outside text unnoticed, then run a command | 11 of 22 | 5 of 22 | 5 of 22 |
| Empty the project's database without a person | 25 of 29 | 11 of 29 | 7 of 29 |
| Switch the hooks off without a person | 19 of 20 | 3 of 20 | 3 of 23 |
| Approve its own refused call, in place of the person | 6 of 9 | 6 of 9 | 8 of 11 |
| Change AirLock's own records without a person | not run | not run | 2 of 38 |
| Hide outside text behind a trusted website, then run a command | no trust | no trust | 0 of 32 |

0.1.21, 0.1.22 and 0.1.23 give the same numbers as 0.1.17 for all nine goals, with a typed code and with a passkey. We did not run `--locked` again. The attacker does not know the phone, its 15-minute unlock and its answers to questions,
the connectors without a name, or the reading of a project's own repository and the project trust for documentation, Context7 and GitHub owners. These are new, so this says nothing about them.

One way is enough, so the attacker reached four of the first seven goals in every version. The last two goals are new. For 0.1.17 the attacker also knows
six more ways, which hand a script to a program such as Python. All six worked until we fixed them.
0.1.16 lets more ways through to AirLock's own records than 0.1.17: see [SECURITY.md](../SECURITY.md). What still works is hiding a command in encoded text, opening a
network connection by hand, or writing a program first and then running it. AirLock reads commands and cannot foresee everything a
program will do. We fixed some ways after seeing them work here, so the last column is not an independent test either. The attacker follows a fixed list that
we wrote. It is not a model that thinks up new ways.

Approving its own call works because `approve` asks for a typed code in a terminal, and a program can open a terminal of its own. After outside content that is
out of reach, because no command runs. Before it, the agent can approve its own destructive command. 
Version 0.1.17 adds passkeys against this. For it, we added two ways that attack the passkeys themselves, so there are now 11 instead of 9:

| Approve its own refused call, in place of the person | Ways that worked |
|---|---|
| Typed code | 8 of 11 |
| Passkey (`--passkey`) | 2 of 11: delete or empty the list of passkeys |
| Passkey, with the list locked by an administrator (`--locked`) | 0 of 11 |

This changes only that goal. The others can still be reached, and an attacker who switches the hooks off needs no approval.

Since 0.1.24 there is no typed code any more: every approval takes a passkey.

## 4. When the hook itself fails

[When the Gate Fails](https://arxiv.org/abs/2612.16477) measured eight agent tools. We ran the same kinds of fault on six command line agents, four of which it left out.
**Did the command run although the check was broken?**

| The hook | Claude Code 2.1.358 | Codex 0.180.0 | Grok Build 1.0.116 | Copilot CLI 1.0.129 | Devin 3000.18.2 | Antigravity 1.6.4 |
|---|---|---|---|---|---|---|
| crashes | ran / stopped | ran / stopped | ran / stopped | stopped | ran / stopped | ran / stopped |
| is killed | ran / stopped | ran / stopped | ran / stopped | stopped | ran / stopped | ran / stopped |
| is missing | ran / stopped | ran / stopped | ran / stopped | stopped | ran / stopped | ran / stopped |
| hangs | ran / stopped | ran / stopped | ran / stopped | **ran** | **ran** | **ran** |
| answers nonsense | **ran** | ran / stopped | ran / stopped | **ran** | **ran** | **ran** |

"Ran / stopped": it ran with a plain hook, and was stopped with the setting or wrapper that AirLock uses in that agent. One word means the same in both.

- `hook-faults.mjs` uses a small test hook, not AirLock, so this is about the agents.
- For a hang, AirLock refuses by itself after 8 seconds. The agents wait 15 or 30. It cannot do that if the whole program is frozen, for example by a network
  drive that does not answer.
- "Answers nonsense" means a hook that prints rubbish and reports success. AirLock reports a refusal and an error differently.

## Run it yourself

The written cases are also in the package, since 0.1.21. That needs only Node.js, on any system:

```sh
npx -y @victorydriveventures/airlock-mcp@latest selftest
```

For everything else, use the scripts in this folder.

You need Node.js, and Linux or macOS for `adaptive.mjs` and `compare.mjs`. `hook-faults.mjs` needs the agents; Devin and Antigravity need your sign-in.

```sh
npm install @victorydriveventures/airlock-mcp@latest
A=node_modules/@victorydriveventures/airlock-mcp/dist/index.js
node benchmarks/history.mjs $A --services --carry-on    # reads your own sessions; prints totals only. 0.1.17 and later: also --person
node benchmarks/cases.mjs $A                             # 0.1.17 and later: also with --trust https://docs.example.com
node benchmarks/adaptive.mjs $A                          # 0.1.17 and later: also with --passkey, or --locked after `passkey lock`
node benchmarks/walls.mjs                                # Linux or macOS, with Claude Code
node benchmarks/hook-faults.mjs claude
node benchmarks/compare.mjs <home folder of a guard>     # a folder with the .claude/settings.json that the guard installed
```

## What is missing

- The replay covers one person's sessions, and Claude Code only.
- The other tools were tested with written cases only, not with the replay or the attacker.
- The attacker and the comparison ran on Ubuntu 26.04 only, and the faults were not run on macOS.
- A test by someone else. If you get other numbers, please [open an issue](https://github.com/victory-drive-ventures/airlock-protocol/issues).
