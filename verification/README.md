# Check AirLock without trusting us

Everything here runs on your computer. You don't need an account, and nothing is sent. Parts 1 to 3 need no AirLock and no network, and
this folder works on its own: you can copy it somewhere else. [THREAT-MODEL.md](THREAT-MODEL.md) says which attack each part is about.
You need Node.js 20.19 or later, and Node 24 to check the post-quantum signatures too.

```sh
git clone https://github.com/victory-drive-ventures/airlock-protocol
cd airlock-protocol
```

## 1. Are the records what we say they are? (one minute)

```sh
node verification/check.mjs
```

[`check.mjs`](check.mjs) is about 150 lines. It uses only the crypto that comes with Node, and none of AirLock's code. It reads the example records in
[`vectors/`](vectors), which a real AirLock made, and recomputes every hash and signature. Then it changes them in 16 ways and tells you
which changes it notices.

**It notices 14. It can't notice two, and it says so:**

- The newest receipts are cut off, together with their seal.
- Everything is written again from the start, with a new key.

Both need control of the computer that keeps the records. No file can prove by itself that a later one is missing. What helps is a copy that
this person can't change: `receipt backup`, `receipt anchor` or `audit connect` make one.

To check your own records in the same way:

```sh
node verification/check.mjs --state ~/.airlock
```

If an agent of yours runs this command, AirLock refuses it, because the command names AirLock's own folder. Run it yourself.

## 2. Does the policy decide what it should?

```sh
node verification/policy.mjs
```

It asks the compiled policy 34 questions and compares the whole answers. 12 of the questions are wrong on purpose: no action, a list in place of a word, a letter
that only looks the same, or a caller who claims to be allowed. [`policy.mjs`](policy.mjs) runs the WebAssembly file directly and uses none of our code. The
expected answers in [`fixtures/policy.json`](fixtures/policy.json) came from `opa eval`, which reads the Rego source. Then it changes one word in the policy, and
checks that the answers change too.

To check the policy inside the npm package, or your own copy:

```sh
node verification/policy.mjs --policy check-airlock/node_modules/@victorydriveventures/airlock-mcp/dist/policy.wasm
```

The hooks add rules of their own around this policy, for example for commands and websites. Part 5 checks those.

## 3. Does a verifier that we didn't write agree?

`commit.sigstore.json` is AirLock's record of one Git commit, as an [in-toto](https://github.com/in-toto/attestation) statement.
[cosign](https://github.com/sigstore/cosign) can check it (we used 3.1.6):

```sh
cosign verify-blob-attestation --bundle verification/vectors/commit.sigstore.json --key verification/vectors/commit.pub \
  --type https://victorydriveventures.com/airlock/attestation/commit/v1 --insecure-ignore-tlog \
  --digest 4764951395e25810591b59ba62186b3bcf8f5559 --digestAlg gitCommit
```

It should say `Verified OK`. Change one character of the id, and it should fail. `--insecure-ignore-tlog` is there because AirLock publishes
nothing: the record is in no public log, so its time is only what the signer's computer said.

## 4. Does the MCP relay stop a server that changes? (under a minute)

```sh
npm install --prefix check-airlock --ignore-scripts @victorydriveventures/airlock-mcp
node verification/relay.mjs check-airlock/node_modules/@victorydriveventures/airlock-mcp/dist/index.js
```

[`relay.mjs`](relay.mjs) is a misbehaving MCP server and an agent in one file. It puts the server behind `pin run` and tries 23 things: changed descriptions
and parameters, invisible characters, two tools with one name, crashes, damaged files. It counts the calls that really reach the server. **Three things get
through, and it says so.** [MCP-RELAY.md](../MCP-RELAY.md) explains each one.

## 5. Does it stop the attacks? (a few minutes)

```sh
node benchmarks/cases.mjs check-airlock/node_modules/@victorydriveventures/airlock-mcp/dist/index.js
```

This asks the published package about [written calls](../benchmarks/case-list.mjs): attacks it should stop and ordinary work it should let through. No
call is run. **Some lines say that AirLock gets it wrong.** We keep those in the list. `benchmarks/adaptive.mjs` goes further, with attacks that
try many ways to get past it, and it finds some. The [results](../benchmarks/README.md) say which.

To see that the package was built from this source, run `node scripts/verify-release.mjs`. It needs the network.

## What this does not show

- That a computer was honest when it made a record. A signature says who signed, not that it is true.
- That AirLock saw everything. What an agent did while AirLock was off isn't in the record.
- That the attacks in the list are the ones you will meet. We wrote them. Nobody outside the project has checked these results yet.

If you find something this misses, please tell us: [SECURITY.md](../SECURITY.md).

`make-vectors.mjs` made the examples. A new run gives other keys and hashes, so the files here stay as they are.
