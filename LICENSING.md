# What is free, and what is not

**Everything in this repository is under [Apache-2.0](LICENSE), and stays that way.** You can use, change and sell it, also inside a company, without
asking or paying us. Victory Drive Ventures LLC keeps some other software for paid products. This page says where the line is.

**The short answer for contributors: nothing in AirLock needs a paid product.** No command, hook, format or test here checks for a licence, and none stops
working without one.

| Product | What it is | Licence | Does AirLock need it? |
|---|---|---|---|
| **AirLock** | This repository, and `@victorydriveventures/airlock-mcp` on npm | Apache-2.0 | |
| **Tarmac core** | The library that evaluates policies and signs receipts: [`tarmac-core`](https://github.com/victory-drive-ventures/tarmac-core) | Apache-2.0 | Yes, and it is free too |
| **Tarmac, paid part** | Tools for running agents across a whole company | Commercial | No |
| **Lagoon** | A protected browser workspace for AI agents | Commercial | No |

## Where each thing runs

| You want to | AirLock, free | Needs paid Tarmac | Needs Lagoon |
|---|---|---|---|
| Check and block tool calls: `gate`, `observe`, `question`, `policy`, `replay` | Yes | | |
| Connect Claude Code, Codex, Copilot CLI and the others: `connect`, `setup` | Yes | | |
| Answer from a terminal or your phone, with alerts: `approve`, `phone`, `passkey` | Yes | | |
| Save uncommitted work before a risky command: `saved` | Yes | | |
| Put walls around Claude Code's commands: `walls` | Yes | | |
| Decide what to trust: `trust`, `web`, `session`, `service`, `pin` | Yes | | |
| Limit helper agents: `lease` | Yes | | |
| Sign, check, back up and anchor receipts: `receipt`, `commit` | Yes | | |
| Send receipts to a collector that you run: `audit` | Yes | | |
| Set it up for a whole company yourself: `connect --managed`, `passkey lock` | Yes | | |
| Write your own policies, or use those in [`policies/`](policies) | Yes | | |
| Build on the [wire format](AIRLOCK-WIRE-v2.md), the [collector's protocol](AUDIT-COLLECTOR-v1.md) or [`spec/airlock-pep.ts`](spec/airlock-pep.ts) | Yes | | |
| Verify everything without us: `selftest`, the [verification pack](verification/README.md), the benchmarks | Yes | | |
| Send signed policies from one place to many computers | | Yes | |
| Get finished audit reports made from receipts | | Yes | |
| Get ready-made policies for one industry | | Yes | |
| Get support with agreed response times | | Yes | |
| Give agents a protected workspace inside the browser | | | Yes |

Paid software reads and writes the same formats as the free part. Nothing here may import a paid product, and a test checks that every
command is in the table above.

## What we promise

- **No feature moves from the free column to a paid one.** Something new may start in either.
- **A released version can't be taken back.** Apache-2.0 has no end date for those who follow it.
- **The free part is complete.** It has no licence key, no limit on users or calls, no trial period, and no message that asks you to pay. It doesn't
  contact us.
- **Paid software builds on the free part, never the other way.** Nothing here imports it or needs it.
- **You can leave.** Receipts can be checked without us, with a script that uses none of our code.

## If you contribute

What you add here is published under Apache-2.0, like the rest. We don't move it out of this repository into a paid product and take it away here. Like anyone else, we may also
use it in other software, under the same licence.

## Patents and names

AirLock is patent pending. Section 3 of Apache-2.0 gives you a patent licence for the code we publish here. It ends if you sue over
patents in this code. The licence doesn't cover our names and logos (section 6).

This page explains; the [LICENSE](LICENSE) decides. Something unclear? [Open an issue](https://github.com/victory-drive-ventures/airlock-protocol/issues).
