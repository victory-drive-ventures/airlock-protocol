// SPDX-License-Identifier: Apache-2.0
// Lists the actions, rules and inputs of policies/airlock.rego for `airlock policy check`: the compiled policy cannot list
// them itself. It reads this one file's own layout and is not a Rego parser, so anything it does not recognize stops the build.
import { createHash } from 'node:crypto'

const INPUTS = ['action', 'amount', 'attestation_scheme', 'limit', 'parent_capabilities', 'requested_capabilities', 'taint_lineage']
const NOT_TAGS = ['ALLOW', 'DENY', 'CHALLENGE_REQUIRED', 'NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

export function policyRules(rego) {
  const source = rego.replace(/\r\n/g, '\n')
  const code = source.replace(/^\s*#.*$/gm, '')
  const all = (re) => [...new Set([...code.matchAll(re)].map((m) => m[1]))].sort()
  const inputs = [...new Set([...all(/\b(?:input|doc)\.(\w+)/g), ...all(/object\.get\((?:input|doc), "(\w+)"/g)])].sort()
  const stray = inputs.filter((i) => !INPUTS.includes(i))
  if (stray.length) throw new Error(`policy check does not vary these policy inputs yet: ${stray.join(', ')}`)
  const rules = code.split(/\n(?=(?:default )?decision\b)/).slice(1).map((block) => {
    const [action, status, reason] = [/input\.action == "([^"]+)"/, /"status": "(\w+)"/, /"reason": (?:sprintf\()?("(?:[^"\\]|\\.)*")/].map((re) => re.exec(block)?.[1])
    const fallback = block.startsWith('default ')
    if (!status || !reason || (!action && !fallback)) throw new Error(`policy check cannot read this rule:\n${block.slice(0, 300)}`)
    return { action: action ?? null, status, reason: JSON.parse(reason) }
  })
  if (new Set(rules.map((r) => JSON.stringify(r))).size !== rules.length) throw new Error('two policy rules share an action, status and reason, so policy check could not tell them apart')
  return { source_sha256: createHash('sha256').update(source).digest('hex'), actions: all(/input\.action == "([^"]+)"/g), schemes: all(/(?:scheme|"attestation_scheme", ""\)) [!=]= "([^"]+)"/g), tags: all(/"([A-Z][A-Z_]{2,})"/g).filter((t) => !NOT_TAGS.includes(t)), rules }
}
