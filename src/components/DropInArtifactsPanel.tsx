// SPDX-License-Identifier: Apache-2.0
import { FileCode, ServerCog, ShieldCheck, Terminal } from 'lucide-react'
import { CodeBlock } from './CodeBlock'
// Imported straight from their real source directories, never from public/:
// policies/airlock.rego and scripts/airlock-mcp-proxy.mjs are the only
// copies of either file anywhere in the repo. `?raw` inlines the file's text
// as a build-time string constant instead of fetching it from a served URL,
// so there is no public/dist path to strip for a VITE_PUBLIC_DEMO build --
// this component (and the constants below) is simply never referenced on
// that branch, and the bundler's tree-shaking drops it (and these raw
// imports) from the output entirely, confirmed by auditing dist/assets/*.js.
import regoSource from '../../policies/airlock.rego?raw'
import proxySource from '../../scripts/airlock-mcp-proxy.mjs?raw'

const MCP_CONFIG_SNIPPET = `{
  "mcpServers": {
    "airlock-guarded-fs": {
      "command": "node",
      "args": [
        "airlock-mcp-proxy.mjs",
        "--",
        "npx", "@modelcontextprotocol/server-filesystem", "/path/to/allow"
      ]
    }
  }
}`

const ENVOY_WASM_FILTER_YAML = `# Envoy HTTP filter loading the compiled Rego policy as a WASM module.
# Requires a Proxy-Wasm <-> OPA ABI bridge (e.g. the open-policy-agent
# opa-envoy-plugin build of Envoy) -- a raw \`opa build -t wasm\` module
# speaks OPA's own C ABI, not the Proxy-Wasm ABI Envoy's generic wasm
# filter expects, so it is not a literal drop-in without that bridge.
name: envoy.filters.http.wasm
typed_config:
  "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
  config:
    name: "airlock_authz"
    root_id: "airlock_authz"
    vm_config:
      runtime: "envoy.wasm.runtime.v8"
      code:
        local:
          filename: "/etc/envoy/policy.wasm"
    configuration:
      "@type": type.googleapis.com/google.protobuf.StringValue
      value: |
        {"entrypoint": "airlock/authz/decision"}
`

const VERIFY_SCRIPT = `#!/usr/bin/env node
// Verify a downloaded Airlock receipt bundle completely offline --
// independent of this page. Usage: node verify.mjs receipt.json
import { readFileSync } from 'node:fs'
import { webcrypto } from 'node:crypto'

const { subtle } = webcrypto
const bundle = JSON.parse(readFileSync(process.argv[2], 'utf8'))

const publicKey = await subtle.importKey(
  'jwk',
  bundle.public_key_jwk,
  { name: 'ECDSA', namedCurve: 'P-256' },
  false,
  ['verify'],
)

// Re-derive the exact canonical bytes that were signed: sorted keys,
// no insignificant whitespace -- must match the page's canonicalization.
function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize)
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([k, v]) => [k, canonicalize(v)]),
    )
  }
  return value
}

const canonical = JSON.stringify(canonicalize(bundle.receipt))
const signature = Buffer.from(bundle.signature_b64, 'base64')

const valid = await subtle.verify(
  { name: 'ECDSA', hash: 'SHA-256' },
  publicKey,
  signature,
  Buffer.from(canonical),
)

console.log(valid ? 'VALID signature' : 'INVALID signature')
process.exit(valid ? 0 : 1)
`

function ArtifactBlock({
  icon: Icon,
  title,
  description,
  code,
  language,
}: {
  icon: typeof FileCode
  title: string
  description: string
  code: string
  language: 'rego' | 'yaml' | 'js'
}) {
  return (
    <section className="flex flex-col gap-3 rounded-2xl border border-zinc-800 bg-panel p-6">
      <div className="flex items-start gap-3">
        <Icon size={20} className="mt-0.5 shrink-0 text-teal-400" />
        <div>
          <h3 className="font-display text-sm font-medium text-zinc-100">{title}</h3>
          <p className="text-xs text-zinc-500">{description}</p>
        </div>
      </div>
      <CodeBlock code={code} language={language} />
    </section>
  )
}

export function DropInArtifactsPanel() {
  return (
    <div className="flex flex-col gap-4">
      <ArtifactBlock
        icon={FileCode}
        title="airlock.rego"
        description="The exact Rego source compiled into policy.wasm, served as-is for review."
        code={regoSource}
        language="rego"
      />
      <ArtifactBlock
        icon={Terminal}
        title="envoy-wasm-filter.yaml"
        description="HTTP filter snippet wiring the same policy into an Envoy sidecar."
        code={ENVOY_WASM_FILTER_YAML}
        language="yaml"
      />
      <ArtifactBlock
        icon={ShieldCheck}
        title="verify.mjs"
        description="Independently verify a downloaded receipt bundle offline, with Node's built-in WebCrypto -- no trust in this page required."
        code={VERIFY_SCRIPT}
        language="js"
      />
      <ArtifactBlock
        icon={ServerCog}
        title="airlock-mcp-proxy.mjs"
        description="A live stdio MCP proxy: evaluates every tools/call against this same compiled policy.wasm, in your own process, before forwarding to a real downstream MCP server."
        code={proxySource}
        language="js"
      />
      <section className="flex flex-col gap-3 rounded-2xl border border-zinc-800 bg-panel p-6">
        <div className="flex items-start gap-3">
          <Terminal size={20} className="mt-0.5 shrink-0 text-teal-400" />
          <div>
            <h3 className="font-display text-sm font-medium text-zinc-100">
              .mcp.json / claude_desktop_config.json
            </h3>
            <p className="text-xs text-zinc-500">
              Drop <code className="text-zinc-400">policy.wasm</code> and{' '}
              <code className="text-zinc-400">airlock-mcp-proxy.mjs</code> next to each other, run{' '}
              <code className="text-zinc-400">npm install @open-policy-agent/opa-wasm</code>, then
              point any MCP client at the proxy instead of the server directly.
            </p>
          </div>
        </div>
        <CodeBlock code={MCP_CONFIG_SNIPPET} language="json" />
      </section>
    </div>
  )
}
