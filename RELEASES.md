# Check a release yourself

Every published version of [`@victorydriveventures/airlock-mcp`](https://www.npmjs.com/package/@victorydriveventures/airlock-mcp)
has a tag here with its source, its Rego policy and the script that built it. You can build it again and compare it with npm:

```sh
git clone https://github.com/victory-drive-ventures/airlock-protocol
git clone https://github.com/victory-drive-ventures/tarmac-core
cd airlock-protocol
node scripts/verify-release.mjs 0.1.12
```

You need git, npm, tar and Node.js 24. The script checks out the version's tags in a temporary folder, installs the locked
dependencies, builds the package, downloads the one on npm, and compares every file. It exits 1 if any file differs.

[`releases/airlock-mcp.json`](releases/airlock-mcp.json) lists, for each version, the two tags, the hash of the package on npm, the
hash of its compiled policy, and the version of OPA that compiled it.

## The policy

The policy is [`policies/airlock.rego`](policies/airlock.rego). The package contains it compiled, as `dist/policy.wasm`. To compile it
again too, install [OPA 1.23.2](https://github.com/open-policy-agent/opa/releases/tag/v1.23.2) and add `--policy`. Set `OPA_BINARY` if it is not on your PATH:

```sh
node scripts/verify-release.mjs 0.1.12 --policy
```

Use that exact version: OPA 1.23.3 compiles the same rules to different bytes. OPA also writes the file's name into the module, so
[`scripts/compile-policy.mjs`](scripts/compile-policy.mjs) gives it the same name on every system. Every receipt also records the hash of the policy
that decided it (since 0.1.10), so you can trace one decision back to these rules.

## What to know

- **Line endings.** Most versions up to 0.1.12 were packed on Windows, and some of their text files have Windows line endings on
  npm. The script ignores that difference, and says how many files it applies to.
- **0.1.0 to 0.1.4.** npm's `policy.wasm` has other bytes than the Rego compiles to now. For 0.1.2 to 0.1.4 that is because OPA wrote
  the path of the build folder into the file; those tags hold a copy without it. For 0.1.0 and 0.1.1 the exact command was not kept. We
  ran both files on the 86,400 inputs of `policy check`, and every decision was the same. The script prints this exception.
- **The tags were added later**, on top of the v1.0 source, after these versions were published. The comparison is what connects
  them to npm, not their dates. Internal notes are left out of them; nothing that goes into the package is.
- **This proves where the package came from, not that it has no flaws.** To report one, see [SECURITY.md](SECURITY.md).

## Making a release

Build from a fresh clone of the tag, never from a working folder. Add the version to `releases/airlock-mcp.json`, tag both
repositories, and run the script against npm after publishing.
