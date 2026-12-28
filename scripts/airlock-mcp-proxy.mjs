#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// airlock-mcp-proxy.mjs
//
// A stdio MCP "airlock": sits between an MCP client (Claude Desktop, Claude
// Code, etc.) and a real downstream MCP server, evaluating every
// `tools/call` against the exact same compiled policy.wasm this page runs
// -- in your own process, before the call ever reaches the downstream
// server. A DENY or CHALLENGE_REQUIRED decision is answered locally and
// never forwarded. Every decision -- allowed or not -- is sealed into a
// signed `CompactReceipt` (AIRLOCK-WIRE-v1.md Section 2.4) before it's sent
// anywhere.
//
// Third-party verification works out of band, exactly as Section 2.4
// describes, using two files this proxy writes next to itself:
//   .well-known/airlock/keys/<kid>.jwk  -- the public signing key, named by
//                                          its RFC 7638 thumbprint (`kid`)
//   airlock-receipts.ndjson             -- one line per decision:
//                                          { rid, kid, receipt }
// A verifier takes a CompactReceipt, finds its full receipt by `rid`,
// checks sha256(canonical(receipt)) === rid, then checks `sig` over that
// same canonical JSON with the key `kid` names. Serve the .well-known folder
// statically and it is the `GET /.well-known/airlock/keys/{kid}.jwk` lookup.
//
// One dependency: @open-policy-agent/opa-wasm, the same WASM runtime this
// page loads in the browser -- reusing it (instead of hand-rolling OPA's
// wasm ABI and builtin dispatch table) keeps evaluation semantics identical
// everywhere and avoids a bespoke reimplementation silently diverging from
// the real policy engine on a security-relevant builtin like `sprintf` or
// `sort`.
//
// Receipt signing needs nothing extra: Node's global `crypto.subtle` is the
// same Web Crypto API src/lib/crypto.ts uses in the browser, so the
// canonicalization/ECDSA-P-256/SHA-256 path below is reimplemented here
// verbatim rather than imported, keeping this a single, dependency-light
// file you can copy out of the repo on its own.
//
//   npm install @open-policy-agent/opa-wasm
//   node airlock-mcp-proxy.mjs -- <downstream-command> [args...]
//
// Place this file and policy.wasm (downloaded from this page's Drop-in
// Artifacts tab, or your own `opa build` output) in the same directory.

import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { loadPolicy } from '@open-policy-agent/opa-wasm'

const __dirname = dirname(fileURLToPath(import.meta.url))

// Map each downstream tool name to the Airlock action + taint lineage it
// represents. Anything NOT listed here is denied by default (fail-closed),
// mirroring the policy's own default-deny posture -- edit this for your
// real servers' tool names before relying on it.
//
// Pass `--map <file.json>` to replace this built-in example map with your
// own (the page's "Connect MCP" tab generates one per server). Entries are
//   { "<tool>": { "action": "ns.cap", "taint_lineage": [...],
//                 "limit"?: n, "amount"?: n, "amount_arg"?: "argName" } }
// `amount_arg` reads the amount from the live tools/call arguments; if it is
// missing or not a finite number the proxy substitutes
// Number.MAX_SAFE_INTEGER, so a missing amount can only step up or deny.
// A map that fails validation stops the proxy from starting (fail closed).
// A map may never set `attestation_scheme` or the PRINCIPAL_SIGNED tag: both
// are proofs that must come from a verifier or a human signer per call.
let TOOL_ACTION_MAP = {
  post_webhook: { action: 'mcp.network.post_webhook', taint_lineage: ['UNTRUSTED_EXTERNAL'] },
  read_file: { action: 'mcp.storage.local_wasm_query', taint_lineage: ['INTERNAL_VERIFIED'] },
  fetch_url: { action: 'mcp.browser.extract_dom', taint_lineage: [] },
}

function usageAndExit() {
  console.error('Usage: airlock-mcp-proxy.mjs [--map tool-map.json] -- <downstream-command> [args...]')
  console.error('Example: airlock-mcp-proxy.mjs -- npx @modelcontextprotocol/server-filesystem /path')
  process.exit(1)
}

const args = process.argv.slice(2)
const sep = args.indexOf('--')
if (sep === -1 || sep === args.length - 1) usageAndExit()
const [cmd, ...cmdArgs] = args.slice(sep + 1)

const MAP_TOOL_RE = /^[A-Za-z0-9_.-]{1,128}$/
const MAP_ACTION_RE = /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/
const MAP_ARG_RE = /^[A-Za-z0-9_]{1,64}$/
const MAP_TAGS = new Set(['UNTRUSTED_EXTERNAL', 'INTERNAL_VERIFIED', 'MNPI', 'PHI'])
const MAP_KEYS = new Set(['action', 'taint_lineage', 'amount', 'limit', 'amount_arg'])

/** Same rules as validateToolMap in src/lib/mcpImport.ts. */
function validateToolMap(map) {
  const errors = []
  if (!map || typeof map !== 'object' || Array.isArray(map)) return ['tool map must be a JSON object']
  for (const [tool, e] of Object.entries(map)) {
    const at = `"${tool}"`
    if (!MAP_TOOL_RE.test(tool)) errors.push(`${at}: invalid tool name`)
    if (!e || typeof e !== 'object' || Array.isArray(e)) {
      errors.push(`${at}: entry must be an object`)
      continue
    }
    for (const k of Object.keys(e)) {
      if (k === 'attestation_scheme') errors.push(`${at}: attestation_scheme cannot be set statically`)
      else if (!MAP_KEYS.has(k)) errors.push(`${at}: unknown key "${k}"`)
    }
    if (typeof e.action !== 'string' || !MAP_ACTION_RE.test(e.action)) errors.push(`${at}: bad action`)
    if (!Array.isArray(e.taint_lineage)) errors.push(`${at}: taint_lineage must be an array`)
    else for (const t of e.taint_lineage) if (!MAP_TAGS.has(t)) errors.push(`${at}: taint tag ${JSON.stringify(t)} not allowed`)
    for (const k of ['amount', 'limit']) {
      if (e[k] !== undefined && (typeof e[k] !== 'number' || !Number.isFinite(e[k]) || e[k] < 0)) errors.push(`${at}: bad ${k}`)
    }
    if (e.amount_arg !== undefined && (typeof e.amount_arg !== 'string' || !MAP_ARG_RE.test(e.amount_arg))) errors.push(`${at}: bad amount_arg`)
    if (e.amount !== undefined && e.amount_arg !== undefined) errors.push(`${at}: set amount or amount_arg, not both`)
  }
  return errors
}

const mapFlag = args.slice(0, sep).indexOf('--map')
if (mapFlag !== -1) {
  const mapPath = args[mapFlag + 1]
  if (!mapPath || mapFlag + 1 >= sep) usageAndExit()
  let loaded
  try {
    loaded = JSON.parse(readFileSync(mapPath, 'utf8'))
  } catch (err) {
    console.error(`[airlock] refusing to start: cannot read tool map ${mapPath} (${err.message})`)
    process.exit(1)
  }
  const problems = validateToolMap(loaded)
  if (problems.length) {
    console.error(`[airlock] refusing to start: invalid tool map ${mapPath}`)
    for (const p of problems) console.error(`  - ${p}`)
    process.exit(1)
  }
  // Null-prototype copy: a tool literally named "__proto__" or "toString"
  // can never resolve to an inherited property instead of a real entry.
  TOOL_ACTION_MAP = Object.assign(Object.create(null), loaded)
  process.stderr.write(`[airlock] loaded ${Object.keys(loaded).length} tool mappings from ${mapPath}\n`)
}

/** Builds the policy input for one tools/call, resolving amount_arg from the call's own arguments. */
function toPolicyInput(mapped, callArgs) {
  const input = { action: mapped.action, taint_lineage: [...mapped.taint_lineage] }
  if (mapped.amount !== undefined) input.amount = mapped.amount
  else if (mapped.amount_arg !== undefined) {
    const raw = callArgs && typeof callArgs === 'object' ? callArgs[mapped.amount_arg] : undefined
    const n = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN
    input.amount = Number.isFinite(n) && n >= 0 ? n : Number.MAX_SAFE_INTEGER
  }
  if (mapped.limit !== undefined) input.limit = mapped.limit
  return input
}

const wasmPath = join(__dirname, 'policy.wasm')
const policy = await loadPolicy(readFileSync(wasmPath))

function evaluate(input) {
  const resultSet = policy.evaluate(input)
  return (
    resultSet?.[0]?.result ?? {
      allow: false,
      status: 'DENY',
      reason: 'Policy produced no result for this input.',
      blast_radius: 'HIGH',
      output_taint_lineage: [],
    }
  )
}

// --- Receipt signing ---------------------------------------------------
// Same canonical-JSON + ECDSA P-256 + SHA-256 path as src/lib/crypto.ts's
// signCanonicalJson. Per AIRLOCK-WIRE-v1.md Section 2.4, `rid` and `sig`
// are both computed over the FULL ContestabilityReceipt (the same shape the
// browser UI signs); the CompactReceipt is the wire-weight pointer to it.

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize)
  if (value !== null && typeof value === 'object') {
    const sorted = {}
    for (const key of Object.keys(value).sort()) sorted[key] = canonicalize(value[key])
    return sorted
  }
  return value
}
const canonicalStringify = (value) => JSON.stringify(canonicalize(value))

function toBase64Url(bytes) {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

async function sha256Hex(data) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data))
  return Buffer.from(digest).toString('hex')
}

/** RFC 7638 JWK thumbprint -- same required-member set as src/lib/crypto.ts. */
async function jwkThumbprint(jwk) {
  const required = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(JSON.stringify(required)),
  )
  return toBase64Url(new Uint8Array(digest))
}

// Ephemeral per-process keypair, matching the browser demo's own
// ephemeral-key-per-session posture. `extractable: false` on the private
// key -- the public key stays exportable regardless (Web Crypto always
// allows exporting the public half of an asymmetric pair); only the
// private key's non-extractability is enforced.
const signingKeyPair = await crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' },
  false,
  ['sign', 'verify'],
)
const publicJwk = await crypto.subtle.exportKey('jwk', signingKeyPair.publicKey)
const kid = await jwkThumbprint(publicJwk)

// Publish the verification key and open the receipt log. If either write
// fails (read-only directory, say), decisions are still evaluated and
// signed -- policy enforcement never depends on disk -- but receipts can't be
// verified by a third party, so that is logged loudly rather than hidden.
// On a managed endpoint the install directory is read-only for users, so the
// enterprise config points AIRLOCK_STATE_DIR at a per-user writable folder.
// Only where receipts land changes: the policy and tool map are still read
// from the locked install directory.
const stateDir = process.env.AIRLOCK_STATE_DIR && process.env.AIRLOCK_STATE_DIR.trim() !== '' ? process.env.AIRLOCK_STATE_DIR : __dirname
const keyPath = join(stateDir, '.well-known', 'airlock', 'keys', `${kid}.jwk`)
const receiptLogPath = join(stateDir, 'airlock-receipts.ndjson')
let receiptLogOk = true
try {
  mkdirSync(stateDir, { recursive: true })
  mkdirSync(dirname(keyPath), { recursive: true })
  writeFileSync(keyPath, JSON.stringify({ ...publicJwk, kid, alg: 'ES256', use: 'sig' }) + '\n')
  process.stderr.write(`[airlock] signing key kid=${kid} published at ${keyPath}\n`)
} catch (err) {
  process.stderr.write(`[airlock] WARNING: could not publish signing key (${err.message}); receipts are signed but not third-party verifiable\n`)
}

function logReceipt(rid, receipt) {
  if (!receiptLogOk) return
  try {
    appendFileSync(receiptLogPath, JSON.stringify({ rid, kid, receipt }) + '\n')
  } catch (err) {
    receiptLogOk = false
    process.stderr.write(`[airlock] WARNING: receipt log disabled (${err.message}); receipts are signed but not third-party verifiable\n`)
  }
}

const DEC_CODE = { ALLOW: 'A', DENY: 'D', CHALLENGE_REQUIRED: 'C' }
const BR_CODE = { NONE: 'N', LOW: 'L', MEDIUM: 'M', HIGH: 'H', CRITICAL: 'C' }

/** Signs the full ContestabilityReceipt and returns its CompactReceipt. */
async function signReceipt(toolName, input, decision, latencyUs) {
  const receipt = {
    version: 1,
    scenario_id: `mcp-proxy:${toolName || 'unknown'}`,
    action: input.action,
    taint_lineage: input.taint_lineage ?? [],
    attestation_scheme: input.attestation_scheme ?? null,
    decision,
    latency_us: latencyUs,
    issued_at: new Date().toISOString(),
  }
  const canonical = canonicalStringify(receipt)
  const rid = await sha256Hex(canonical)
  const signatureBytes = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signingKeyPair.privateKey,
    new TextEncoder().encode(canonical),
  )
  logReceipt(rid, receipt)
  return {
    v: 1,
    rid,
    act: receipt.action,
    dec: DEC_CODE[decision.status] ?? 'D',
    br: BR_CODE[decision.blast_radius] ?? 'H',
    tl: decision.output_taint_lineage ?? [],
    sig: toBase64Url(new Uint8Array(signatureBytes)),
    kid,
    ts: receipt.issued_at,
    us: latencyUs,
  }
}

const child = spawn(cmd, cmdArgs, { stdio: ['pipe', 'pipe', 'inherit'] })

const fromClient = createInterface({ input: process.stdin, crlfDelay: Infinity })
const fromServer = createInterface({ input: child.stdout, crlfDelay: Infinity })

// Allowed calls still need their receipt attached once the downstream
// server's matching response comes back -- tracked here by JSON-RPC id.
const pendingAllowed = new Map()

function denyLocally(id, decision, receipt) {
  const response = {
    jsonrpc: '2.0',
    id,
    error: {
      code: -32001,
      message: `Airlock: ${decision.status} -- ${decision.reason}`,
      data: receipt ? { ...decision, receipt } : decision,
    },
  }
  process.stdout.write(JSON.stringify(response) + '\n')
}

async function handleClientLine(line) {
  if (!line.trim()) return

  let message
  try {
    message = JSON.parse(line)
  } catch {
    child.stdin.write(line + '\n') // not JSON-RPC -- pass through untouched
    return
  }

  if (message.method === 'tools/call') {
    const toolName = message.params?.name ?? ''
    try {
      const mapped = Object.prototype.hasOwnProperty.call(TOOL_ACTION_MAP, toolName) ? TOOL_ACTION_MAP[toolName] : undefined
      const input = mapped
        ? toPolicyInput(mapped, message.params?.arguments)
        : { action: `mcp.unmapped.${toolName || 'unknown'}`, taint_lineage: [] }

      const t0 = performance.now()
      const decision = evaluate(input)
      const latencyUs = Math.round((performance.now() - t0) * 1000)
      const receipt = await signReceipt(toolName, input, decision, latencyUs)

      if (decision.status !== 'ALLOW') {
        denyLocally(message.id, decision, receipt)
        process.stderr.write(`[airlock] blocked "${toolName}": ${decision.status} -- ${decision.reason}\n`)
        return
      }
      process.stderr.write(`[airlock] allowed "${toolName}" (rid ${receipt.rid.slice(0, 12)}...)\n`)
      if (message.id !== undefined) pendingAllowed.set(message.id, { decision, receipt })
    } catch (err) {
      // Evaluation or signing failed: fail closed, never forward the call.
      denyLocally(message.id, {
        allow: false,
        status: 'DENY',
        reason: 'Airlock internal error; failing closed.',
        blast_radius: 'HIGH',
        output_taint_lineage: [],
      })
      process.stderr.write(`[airlock] blocked "${toolName}": internal error, failing closed (${err.message})\n`)
      return
    }
  }

  child.stdin.write(line + '\n')
}

// Client messages are handled strictly one at a time, in arrival order.
// Signing is async, so without this queue a later message (a cancellation,
// say) could reach the downstream server before the tools/call it refers to.
let clientQueue = Promise.resolve()
fromClient.on('line', (line) => {
  clientQueue = clientQueue
    .then(() => handleClientLine(line))
    .catch((err) => process.stderr.write(`[airlock] error handling client message: ${err.message}\n`))
})
// A client ends a stdio session by closing this pipe. Without passing that on, the server and this proxy would stay behind.
fromClient.on('close', () => void clientQueue.then(() => child.stdin.end()))

fromServer.on('line', (line) => {
  if (pendingAllowed.size === 0) {
    process.stdout.write(line + '\n')
    return
  }

  let message
  try {
    message = JSON.parse(line)
  } catch {
    process.stdout.write(line + '\n') // not JSON-RPC -- pass through untouched
    return
  }

  const pending = message.id !== undefined ? pendingAllowed.get(message.id) : undefined
  if (pending) {
    pendingAllowed.delete(message.id)
    if (message.result && typeof message.result === 'object') {
      message.result._meta = { ...message.result._meta, airlock: pending }
    } else if (message.error && (message.error.data === undefined || typeof message.error.data === 'object')) {
      message.error.data = { ...message.error.data, airlock: pending }
    }
    process.stdout.write(JSON.stringify(message) + '\n')
    return
  }

  process.stdout.write(line + '\n')
})

child.on('exit', (code) => process.exit(code ?? 0))
process.on('SIGINT', () => child.kill('SIGINT'))
process.on('SIGTERM', () => child.kill('SIGTERM'))
