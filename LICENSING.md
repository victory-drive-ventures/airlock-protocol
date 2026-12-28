# What is free, and what is not

**Everything in this repository is under [Apache-2.0](LICENSE), and stays that way.** You can use, change and sell it, also inside a company, without
asking or paying us. Victory Drive Ventures LLC keeps some other software for paid products. This page says where the line is.

| | Free, Apache-2.0 | Kept for paid products |
|---|---|---|
| **Formats** | The wire format ([v1](AIRLOCK-WIRE-v1.md), [v2](AIRLOCK-WIRE-v2.md)), receipts, seals, leases, the record of a commit, and the [collector's protocol](AUDIT-COLLECTOR-v1.md) | None. Paid software reads and writes these same formats |
| **Policy** | The core policy and every policy in [`policies/`](policies), with their tests | Ready-made policy packs for single industries |
| **Hooks and commands** | Every hook and command of `@victorydriveventures/airlock-mcp`: `setup`, `gate`, `approve`, `trust`, `passkey`, `service`, `pin`, `lease`, `policy`, `commit`, `receipt`, `audit` and the rest | None |
| **For developers** | `airlock-protocol/wire`, the policy-check interface ([`spec/airlock-pep.ts`](spec/airlock-pep.ts)), the plugins, and [`tarmac-core`](https://github.com/victory-drive-ventures/tarmac-core) | Nothing that the free part needs |
| **Checking** | The [verification pack](verification/README.md), the Python verifier, the benchmarks | Finished audit reports made from receipts |
| **For a whole company** | `--managed` setup, `passkey lock`, and sending receipts to a collector you run | Signed distribution of policies to many computers, and support with agreed response times |

## What we promise

- **No feature moves from the free column to the paid one.** Something new may start in either.
- **A released version can't be taken back.** Apache-2.0 has no end date for those who follow it.
- **The free part is complete.** It has no licence key, no limit on users or calls, no trial period, and no message that asks you to pay. It doesn't
  contact us.
- **Paid software builds on the free part, never the other way.** Nothing here imports it or needs it.
- **You can leave.** Receipts can be checked without us, with a script that uses none of our code.

## Patents and names

AirLock is patent pending. Section 3 of Apache-2.0 gives you a patent licence for the code we publish here. It ends if you sue over
patents in this code. The licence doesn't cover our names and logos (section 6).

This page explains; the [LICENSE](LICENSE) decides. Something unclear? [Open an issue](https://github.com/victory-drive-ventures/airlock-protocol/issues).
