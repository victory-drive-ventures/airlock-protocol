# What AirLock costs

Measured on December 28, 2026, with `airlock-mcp` 0.1.18, on one laptop. We ran it ourselves. The [script](overhead.mjs) is here, so you
can run it too.

**In short**

- **The hooks cost the most: about 350 ms for each tool call on Windows, and 200 ms on Ubuntu.** Your agent starts a new program before and after every
  call. On Windows, more than half of that time is Node.js starting.
- **0.1.19 is faster.** Side by side, a tool call took 56 ms less on Windows (395 to 339 ms) and 50 ms less on Ubuntu (246 to 196 ms).
- The MCP relay (`pin run`) adds about 2 ms to each call on Windows, and 0.6 ms on Ubuntu. It keeps running, and uses up to 78 MB of memory.
- A session with 440 earlier calls was not slower than a new one.

## Between an agent and an MCP server

A real server, `@modelcontextprotocol/server-everything` 2.5.0, with and without AirLock in front of it. 5 rounds of 1,000 calls, one at a time: 9 of 10
are small, and 1 of 10 carries 16 KB each way. Each number is the median of the five rounds.

| | Median call | 95% are faster than | 99% are faster than | Added to the median | CPU per call | Memory, at most | Added to the start |
|---|---|---|---|---|---|---|---|
| **Windows 11** | | | | | | | |
| No AirLock | 0.29 ms | 0.72 ms | 1.25 ms | | | | |
| `pin run` | 2.22 ms | 3.14 ms | 3.88 ms | **1.93 ms** | 1.08 ms | 67 MB | 202 ms |
| Policy proxy | 2.14 ms | 2.95 ms | 3.62 ms | **1.85 ms** | 1.76 ms | 70 MB | 141 ms |
| **Ubuntu 26.04 (WSL2)** | | | | | | | |
| No AirLock | 0.32 ms | 0.77 ms | 1.34 ms | | | | |
| `pin run` | 0.91 ms | 1.69 ms | 2.43 ms | **0.59 ms** | 0.55 ms | 78 MB | 67 ms |
| Policy proxy | 1.39 ms | 2.29 ms | 2.96 ms | **1.07 ms** | 1.02 ms | 79 MB | 68 ms |

CPU and memory are AirLock's own, without the server's. `pin run` compares each tool's definition with what you approved, and reads your approvals again for
every call, so that taking one back counts at once. The policy proxy ([an example](../scripts/airlock-mcp-proxy.mjs), not in the npm package) checks each call
against the policy and signs a receipt.

This server answers in a third of a millisecond. Next to a server that asks a website, 2 ms is hard to notice.

## The hooks of an agent

What `setup` connects: one program before each call, and one after it. 40 runs each.

| One run | Windows: median | 95% are faster than | CPU | Memory | Ubuntu: median | 95% are faster than | CPU | Memory |
|---|---|---|---|---|---|---|---|---|
| Node.js with an empty program | 97 ms | 112 ms | 62 ms | 50 MB | 31 ms | 39 ms | 30 ms | 47 MB |
| Before a call | 188 ms | 228 ms | 171 ms | 62 MB | 108 ms | 129 ms | 117 ms | 68 MB |
| After a call | 161 ms | 196 ms | 155 ms | 60 MB | 92 ms | 111 ms | 96 ms | 65 MB |
| Before a call, after 440 others | 182 ms | 219 ms | 155 ms | 62 MB | 109 ms | 132 ms | 117 ms | 68 MB |
| After a call, after 440 others | 155 ms | 177 ms | 140 ms | 60 MB | 89 ms | 105 ms | 94 ms | 65 MB |

The memory is free again as soon as the program ends. The call measured here reads a file. A shell command can take longer, because AirLock also reads the
scripts it runs and the repository's Git settings.

### Faster since 0.1.19

Up to 0.1.18, each hook also loaded Node's web client and a YAML reader, which it never used. We ran both versions in turns, 40 times each:

| Median of one run | Windows: 0.1.18 | 0.1.19 | Ubuntu: 0.1.18 | 0.1.19 |
|---|---|---|---|---|
| Node.js with an empty program | 98 ms | | 30 ms | |
| Before a call | 209 ms | **181 ms** | 129 ms | **103 ms** |
| After a call | 186 ms | **158 ms** | 117 ms | **93 ms** |

The computer was a little slower at that moment than for the tables above, so compare only numbers within one table. Every check stays the same.

## Where compute still happens

AirLock runs on your computer, and we run no servers for it. That doesn't mean that nothing else computes:

| What | Where |
|---|---|
| Deciding a call, comparing definitions, signing and checking receipts | **Your computer.** The tables above are its cost |
| The AI model | Your agent's provider, as without AirLock. A refused call costs one more answer from the model, and we did not measure that |
| MCP servers and connected services | Wherever they ran before. AirLock doesn't move them |
| Installing and updating | npm's servers send the package |
| `audit connect`, if you turn it on | A collector that you or your company runs. It receives and checks the receipts |
| `receipt anchor`, if you use it | A public time-stamping service. It receives one fingerprint |
| Claude Code in the cloud, if you connect it | Anthropic's computers run both the agent and AirLock's hooks |

## What this does not show

- One laptop (AMD Ryzen 7 4700U, 8 threads, 16 GB) with Node.js 24.19, and no Mac. Ubuntu ran inside Windows, with half of the memory.
- One MCP server, one call at a time. Calls that overlap were not measured.
- The end of a turn, when AirLock signs that turn's receipts together. It was not measured.
- The wait for a person, when a call needs approval. For most people that will be the largest cost. [How often it happens](README.md#1-how-often-airlock-stops-ordinary-work).

## Run it yourself

About two minutes, on a computer that is doing nothing else:

```sh
npm install --prefix check --ignore-scripts @victorydriveventures/airlock-mcp@0.1.18 @modelcontextprotocol/server-everything@2.5.0
node benchmarks/overhead.mjs check/node_modules/@victorydriveventures/airlock-mcp/dist/index.js \
  check/node_modules/@modelcontextprotocol/server-everything/dist/index.js --calls 1000 --hooks 40 --pile 400
```

Run it in this repository after `npm ci` ([how](../README.md#building-from-source)): the policy proxy needs one package from it. It writes only to
temporary folders, and deletes them.
