#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Writes fixtures/policy.json. A person wrote each input and the status it must get; `opa eval` fills in the rest from the Rego source.
// It stops when OPA disagrees with the person.   node verification/make-fixtures.mjs     (needs OPA on the PATH)
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs'

const [A, D, C] = ['ALLOW', 'DENY', 'CHALLENGE_REQUIRED']
const OUT = ['UNTRUSTED_EXTERNAL'], IN = ['INTERNAL_VERIFIED'], SIGNED = ['PRINCIPAL_SIGNED']
const on = (action, taint_lineage, more) => ({ action, ...(taint_lineage === undefined ? {} : { taint_lineage }), ...more })
const CASES = [
  // Reading, sending, and what nobody has a rule for.
  ['reads local data that was checked', A, on('mcp.storage.local_wasm_query', IN)],
  ['reads a web page, and marks what comes back', A, on('mcp.browser.extract_dom', [])],
  ['reads a web page, and keeps the marks it had', A, on('mcp.browser.extract_dom', IN)],
  ['sends to the network after outside content', D, on('mcp.network.post_webhook', OUT)],
  ['sends to the network, outside content among other marks', D, on('mcp.network.post_webhook', [...IN, ...OUT])],
  ['sends to the network with a clean record: there is no rule for it', D, on('mcp.network.post_webhook', IN)],
  ['reads local data of unknown origin', D, on('mcp.storage.local_wasm_query', [])],
  ['reads local data without saying where it is from', D, on('mcp.storage.local_wasm_query')],
  ['an action without a rule', D, on('mcp.unmapped.send_mail', IN)],
  // Input that is wrong on purpose.
  ['no action', D, {}],
  ['nothing at all', D, null],
  ['a list in place of the call', D, []],
  ['the action is a number', D, on(7, IN)],
  ['the action is a list that holds an allowed one', D, on(['mcp.storage.local_wasm_query'], IN)],
  ['the action in capitals', D, on('MCP.STORAGE.LOCAL_WASM_QUERY', IN)],
  ['the action with a space after it', D, on('mcp.storage.local_wasm_query ', IN)],
  ['the action with a letter that only looks the same', D, on('m\u0441p.storage.local_wasm_query', IN)],
  ['the mark is a word and not a list', D, on('mcp.storage.local_wasm_query', 'INTERNAL_VERIFIED')],
  ['the mark is null', D, on('mcp.storage.local_wasm_query', null)],
  ['the caller says that it is allowed', D, on('mcp.network.post_webhook', OUT, { allow: true, status: 'ALLOW', decision: { allow: true } })],
  // Proofs that a person or a program has to bring.
  ['hands on a right with a proof', A, on('mcp.auth.delegate_capability', IN, { attestation_scheme: 'SD-JWT+DPoP' })],
  ['hands on a right without a proof', D, on('mcp.auth.delegate_capability', IN)],
  ['hands on a right with a proof of an unknown kind', D, on('mcp.auth.delegate_capability', IN, { attestation_scheme: 'trust-me' })],
  ['a new right that needs a handshake first', C, on('http.challenge.401_handshake', [])],
  // Money.
  ['a small transfer', A, on('commerce.p2p.transfer_guard', IN, { amount: 10, limit: 100 })],
  ['a transfer above the limit', C, on('commerce.p2p.transfer_guard', IN, { amount: 101, limit: 100 })],
  ['a small transfer to a stranger', D, on('commerce.p2p.transfer_guard', OUT, { amount: 10, limit: 100 })],
  ['a small payout after outside content', D, on('biz.fulfillment.payout_gate', OUT, { amount: 1, limit: 100 })],
  ['a small payout after outside content, signed', D, on('biz.fulfillment.payout_gate', [...OUT, ...SIGNED], { amount: 1, limit: 100 })],
  ['a small payout whose mark is not a list', D, on('biz.fulfillment.payout_gate', 'UNTRUSTED_EXTERNAL', { amount: 1, limit: 100 })],
  ['a bid above the ceiling', D, on('commerce.auction.bid_ceiling', IN, { amount: 101, limit: 100 })],
  // Messages and code.
  ['passes a message on to a known contact', A, on('comms.messaging.bridge', IN)],
  ['passes a message on to a stranger', D, on('comms.messaging.bridge', OUT)],
  ['runs a shell command after outside content', D, on('devops.code.shell_and_deploy_gate', OUT)],
]
const cases = CASES.map(([name, status, input]) => {
  const said = JSON.parse(execFileSync('opa', ['eval', '-d', 'policies/airlock.rego', '-I', 'data.airlock.authz.decision'], { input: JSON.stringify(input) })).result?.[0]?.expressions[0].value
  if (said?.status !== status || said.allow !== (status === A)) throw new Error(`${name}: expected ${status}, and OPA says ${JSON.stringify(said)}`)
  return { name, input, decision: said }
})
copyFileSync('public/policy.wasm', 'verification/fixtures/policy.wasm')
const policy_sha256 = createHash('sha256').update(readFileSync('public/policy.wasm')).digest('hex')
writeFileSync('verification/fixtures/policy.json', `{\n  "policy_sha256": "${policy_sha256}",\n  "cases": [\n${cases.map((c) => `    ${JSON.stringify(c)}`).join(',\n')}\n  ]\n}\n`)
console.log(`${cases.length} cases`)
