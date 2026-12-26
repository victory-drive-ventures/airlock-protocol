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
- A published package that does not match its source: see [RELEASES.md](RELEASES.md)

## Known limits

These are documented, and not vulnerabilities by themselves. A new way to make one of them worse is in scope.

- A program that runs as you can edit or delete AirLock's files, unsealed receipts and rules, and can make its own signing
  keys. Signing keys are made for the purpose and thrown away: they show that a record was not changed, not who made it.
- In Claude Code, a project's own `.claude/settings.json` can switch the hooks off. An administrator can prevent that with
  `connect claude-code --managed`.
- AirLock judges the tool, not the command inside it. A shell command that downloads a page does not mark the session as
  having read outside content, and reading stays allowed afterwards, which can carry data out.
- Local files count as trusted.
- The policy takes `attestation_scheme` as already checked. The software that calls it must verify the proof first.
- In Codex, the hosted web search calls no hook, so it does not mark the session.

The browser demo is a demonstration: its scenarios use made-up data, and its signing key lasts as long as the tab.
