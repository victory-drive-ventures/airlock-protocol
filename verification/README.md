# Check AirLock without trusting us

Everything here runs on your computer. You don't need an account, and nothing is sent. Parts 1 and 2 need no AirLock and no network.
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

## 2. Does a verifier that we didn't write agree?

`commit.sigstore.json` is AirLock's record of one Git commit, as an [in-toto](https://github.com/in-toto/attestation) statement.
[cosign](https://github.com/sigstore/cosign) can check it (we used 3.1.6):

```sh
cosign verify-blob-attestation --bundle verification/vectors/commit.sigstore.json --key verification/vectors/commit.pub \
  --type https://victorydriveventures.com/airlock/attestation/commit/v1 --insecure-ignore-tlog \
  --digest 4764951395e25810591b59ba62186b3bcf8f5559 --digestAlg gitCommit
```

It should say `Verified OK`. Change one character of the id, and it should fail. `--insecure-ignore-tlog` is there because AirLock publishes
nothing: the record is in no public log, so its time is only what the signer's computer said.

## 3. Does it stop the attacks? (a few minutes)

```sh
npm install --prefix check-airlock --ignore-scripts @victorydriveventures/airlock-mcp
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
