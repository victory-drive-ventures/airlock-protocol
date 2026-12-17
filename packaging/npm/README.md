# airlock-protocol

AirLock checks every action an AI agent tries to take, before it happens. A written
[Rego](https://www.openpolicyagent.org/) policy, compiled to WebAssembly, runs in your own process. Every
decision, allowed or refused, is sealed in an ECDSA P-256 signed receipt that anyone can verify offline.

Patent pending. Licensed under Apache-2.0. Not affiliated with other projects named "airlock".

## MCP proxy

Put the proxy in front of any stdio MCP server:

```sh
npx airlock-protocol --map tool-map.json -- node my-mcp-server.js
```

Tools that are not in the map are refused. A map entry names the action and the taint on its data:

```json
{ "read_file": { "action": "mcp.storage.local_wasm_query", "taint_lineage": ["INTERNAL_VERIFIED"] } }
```

- A refused call is answered with JSON-RPC error `-32001` and its signed receipt. It never reaches the server.
- The public key and receipt log go to `~/.airlock`, or to `AIRLOCK_STATE_DIR` if you set it.
- The signing key is created for each process and cannot be exported.
- On Windows, start `.cmd` launchers through the shell: `-- cmd /c npx my-mcp-server`.

## SDK

```js
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { createAirlockPep, httpBinding } from 'airlock-protocol/wire'
import { createAirlockPolicy, createSigningIdentity } from 'airlock-protocol/runtime'

const wasm = await readFile(fileURLToPath(import.meta.resolve('airlock-protocol/policy.wasm')))
const policy = await createAirlockPolicy(wasm)
const pep = createAirlockPep({ mode: 'enforce', policy, signer: await createSigningIdentity() })

const input = { action: 'mcp.network.post_webhook', taint_lineage: ['UNTRUSTED_EXTERNAL'] }
const decision = await pep.evaluate(input)
const receipt = await pep.sign(input, decision)
const challenge = decision.status === 'CHALLENGE_REQUIRED' ? await pep.challenge(decision) : undefined
const { status, headers } = httpBinding(decision, receipt, { challenge }) // 401, 403, or null when allowed
```

## What it does not do

`attestation_scheme` is treated as a claim that something upstream already verified. The policy does not check
an SD-JWT, DPoP or zero-knowledge proof itself, so set that field only after your gateway has.

Copyright 2026 Victory Drive Ventures LLC. See `LICENSE` and `NOTICE`.
