# Roadmap

**Part 1 is in versions 0.1.15 and 0.1.16, part 2 in 0.1.18, and the benchmark in part 4 is published. Part 3 is not built yet.** This page says
what we plan to try, and what each idea can't do. What AirLock does today is in the
[README](README.md) and in [the package's own page](packages/mcp/README.md).

The aim is a signed, checkable record of what your coding agents did before you merge.

## 1. Show what the record missed

`airlock commit sign` signs a summary of what AirLock recorded. Up to 0.1.14, it couldn't show what AirLock never saw. Now a check for pull
requests compares each changed file with the receipts:

| Result | Meaning |
|---|---|
| Covered | An unbroken chain of recorded agent edits leads from the old version of the file to the new one |
| During a command | The file changed while a recorded shell command was running. Since 0.1.16 |
| Partly covered | Some edits were recorded, but something else also changed the file |
| Unknown | No recorded edit explains the change |

To do this, AirLock records a hash of a file before and after each edit. The summary covers one repository, not everything on
the computer. The first version is for Claude Code and Codex.

**What it can't do:** tell a person's own edit from an agent that got around AirLock. Both are "unknown".

**Done:** it catches the planted bypasses in a [public test repository](https://github.com/victory-drive-ventures/airlock-coverage-test).
**Not good enough yet:** in 0.1.15, files changed by a shell command or a formatter were always "unknown", and that is common. We looked at 120 of our own
commits from December 20 to 26, 2026. An agent had used its edit tool on at most 231 of the 977 changed files (24%), so the rest could
not have been "covered". Only 7 commits could have passed with `--require-covered`. Since 0.1.16, files that
changed during a recorded command have a weaker label of their own. We have not measured yet how much that leaves unknown. Until
then, use the labels to choose what to review, not to block every merge.

## 2. Use a shared format

**In 0.1.18:** `commit sign --in-toto` writes the summary as an [in-toto](https://github.com/in-toto/attestation) statement, and `commit verify` reads it.
The older format stays, because it works with an SSH key that needs a touch. We describe the statement [on its own page](https://victorydriveventures.com/airlock/attestation/commit/v1/).
It is our own kind of statement, not a standard one. The proposed [Agentic Process Evidence](https://github.com/in-toto/attestation/issues/600) also describes
a whole commit. The proposals for [agent actions](https://github.com/in-toto/attestation/pull/588) and
[agent decisions](https://github.com/in-toto/attestation/pull/591) are closer to single receipts. When we looked in December 2026, none of the three was a standard yet.

**Done:** [cosign](https://github.com/sigstore/cosign) accepts an AirLock record, and refuses a changed one. You can [try it](verification/README.md).

## 3. Distrust that travels with the code

Today, a session that read outside content is locked, and that knowledge ends with the session. The code it wrote looks like any other.
We want the label to stay with the code:

1. An agent reads a web page, then edits code. Each changed block gets a signed label for the source.
2. The label travels with the code through clones, pull requests and CI.
3. When another agent opens that code, on another computer or in another tool, it inherits the distrust.
4. Only a person who approves that exact change clears it, and the approval is signed too.

What has to be solved first:

- A normal `git clone` doesn't fetch Git notes, so labels need a place in the repository itself.
- Rebasing and squashing change commit ids, so a label has to follow the content, not the commit.
- Anyone can delete a label. A missing one must mean "unknown", never "clean", and a check outside the agent's reach must enforce that.
- An agent must not be able to sign for a person. That needs a key it can't use, such as a hardware key that waits for a touch.
- Labels must not reveal private addresses, or carry instructions to the next agent.
- Too many labels, and people approve without reading.

This would not replace the session lock. The lock stops an agent that just read a hostile page from running a command now, and a label on
code can't do that.

Related work: [agent-blackbox](https://github.com/developerfred/agent-blackbox/pull/27) distrusts instruction files that a tainted session
wrote, on one computer. [Flowsh](https://arxiv.org/abs/2611.41839) keeps labels with whole files between sessions, in file attributes that
Git doesn't store.

**Done when** a label made on one computer locks a session on another, and survives a rebase, a squash and a reformat.

## 4. A benchmark we could lose

**Published with 0.1.16:** [the results](benchmarks/README.md), including what AirLock misses and how often it stops ordinary work. They cover hooks
that crash, hang or answer badly in six agents, attacks that adapt, calls stopped by mistake, and other tools like AirLock.

**Done when** someone outside the project has run the scripts and got the same numbers, or shown us why not.
