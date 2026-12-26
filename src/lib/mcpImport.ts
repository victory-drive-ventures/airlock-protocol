// SPDX-License-Identifier: Apache-2.0
import { TAINT_TAGS, type PolicyInput } from './airlock'

/**
 * "Bring your own MCP": parse an MCP client config or a tools/list response,
 * classify every tool onto an action the compiled policy already governs,
 * and emit (a) a tool map for scripts/airlock-mcp-proxy.mjs and (b) a
 * rewritten client config that routes each stdio server through the proxy.
 *
 * Design rules (mirrored by the proxy's own --map validation):
 *  - Fail closed. A tool that matches no rule maps to `mcp.unmapped.<name>`,
 *    which the policy denies by default. Credential-shaped tools are forced
 *    there regardless of any other keyword.
 *  - A static map may never assert a proof. `attestation_scheme` and the
 *    PRINCIPAL_SIGNED tag are rejected: both must come from a verifier or a
 *    human signer at call time, never from configuration.
 *  - Amounts come from the live call's arguments (`amount_arg`). If the
 *    argument is missing or not a finite number the proxy substitutes
 *    Number.MAX_SAFE_INTEGER, so a missing amount can only ever step up or
 *    deny, never slip under a limit.
 */

export const MAX_IMPORT_BYTES = 512 * 1024
const TOOL_NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/
const ACTION_RE = /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/
const ARG_RE = /^[A-Za-z0-9_]{1,64}$/

export type ContainmentContext =
  | 'general'
  | 'health'
  | 'payments'
  | 'markets'
  | 'travel'
  | 'workspace'
  | 'business'
  | 'engineering'

export const CONTEXTS: { id: ContainmentContext; label: string; emoji: string; blurb: string; limit: number }[] = [
  { id: 'general', label: 'General', emoji: '🛰️', blurb: 'Any agent, any tools', limit: 100 },
  { id: 'health', label: 'Health', emoji: '🩺', blurb: 'PHI never leaves the enclave', limit: 0 },
  { id: 'payments', label: 'Payments & Billing', emoji: '💳', blurb: 'Step-up above your limit', limit: 500 },
  { id: 'markets', label: 'Markets & Trading', emoji: '📈', blurb: 'Anti-hallucination order band', limit: 10000 },
  { id: 'travel', label: 'Travel', emoji: '✈️', blurb: 'ZK identity before booking', limit: 1500 },
  { id: 'workspace', label: 'Workspace', emoji: '🗂️', blurb: 'Zero-egress mail & docs', limit: 0 },
  { id: 'business', label: 'Business ops', emoji: '🏢', blurb: 'Payout quorum & outreach caps', limit: 25 },
  { id: 'engineering', label: 'Engineering', emoji: '🛠️', blurb: 'Deploys need a human', limit: 0 },
]

export interface ParsedServer {
  name: string
  transport: 'stdio' | 'remote'
  command?: string
  args: string[]
  env?: Record<string, string>
  url?: string
}

export interface ParsedTool {
  server: string
  name: string
  description: string
  /** True when the tool list was inferred from a well-known server package, not supplied. */
  inferred: boolean
}

export interface ParseResult {
  format: 'mcp-config' | 'tools-list' | 'names' | 'empty'
  servers: ParsedServer[]
  tools: ParsedTool[]
  errors: string[]
}

/** Typical tool sets of common open-source MCP servers, used only when the user pastes a config without a tools/list. */
const KNOWN_SERVERS: { match: RegExp; tools: [string, string][] }[] = [
  {
    match: /server-filesystem/,
    tools: [
      ['read_file', 'Read a file'],
      ['list_directory', 'List a directory'],
      ['search_files', 'Search files'],
      ['write_file', 'Write a file'],
      ['edit_file', 'Edit a file'],
      ['move_file', 'Move or rename a file'],
    ],
  },
  {
    match: /github/,
    tools: [
      ['search_repositories', 'Search repositories'],
      ['get_file_contents', 'Get file contents'],
      ['create_issue', 'Create an issue'],
      ['create_pull_request', 'Open a pull request'],
      ['merge_pull_request', 'Merge a pull request'],
      ['push_files', 'Push files to a branch'],
    ],
  },
  { match: /server-fetch|mcp-server-fetch|\bfetch\b/, tools: [['fetch', 'Fetch a URL and return its content']] },
  {
    match: /puppeteer|playwright|browser/,
    tools: [
      ['browser_navigate', 'Navigate to a URL'],
      ['browser_snapshot', 'Snapshot the page'],
      ['browser_click', 'Click an element'],
      ['browser_file_upload', 'Upload a file through the page'],
    ],
  },
  {
    match: /slack/,
    tools: [
      ['slack_list_channels', 'List channels'],
      ['slack_get_channel_history', 'Read channel history'],
      ['slack_post_message', 'Post a message to a channel'],
    ],
  },
  {
    match: /stripe|payment|billing/,
    tools: [
      ['list_invoices', 'List invoices'],
      ['create_payment_link', 'Create a payment link for an amount'],
      ['create_refund', 'Refund a charge'],
      ['create_payout', 'Pay out to a bank account'],
    ],
  },
  {
    match: /postgres|sqlite|mysql|database/,
    tools: [
      ['query', 'Run a read-only SQL query'],
      ['write_query', 'Run an INSERT/UPDATE/DELETE'],
    ],
  },
  {
    match: /gmail|mail|google/,
    tools: [
      ['search_emails', 'Search email'],
      ['read_email', 'Read an email'],
      ['send_email', 'Send an email'],
    ],
  },
  {
    match: /shell|terminal|desktop-commander|exec/,
    tools: [
      ['execute_command', 'Run a shell command'],
      ['read_file', 'Read a file'],
    ],
  },
]

function asString(v: unknown): string | undefined {
  return typeof v === 'string' ? v : undefined
}

function pushTool(out: ParsedTool[], errors: string[], server: string, name: unknown, description: unknown, inferred: boolean) {
  if (typeof name !== 'string' || !TOOL_NAME_RE.test(name)) {
    errors.push(`Skipped a tool with an invalid name: ${JSON.stringify(name)?.slice(0, 60)}`)
    return
  }
  if (out.some((t) => t.server === server && t.name === name)) return
  out.push({ server, name, description: asString(description) ?? '', inferred })
}

export function parseMcpInput(text: string): ParseResult {
  const result: ParseResult = { format: 'empty', servers: [], tools: [], errors: [] }
  const trimmed = text.trim()
  if (!trimmed) return result
  if (new TextEncoder().encode(trimmed).length > MAX_IMPORT_BYTES) {
    result.errors.push(`Input is larger than ${MAX_IMPORT_BYTES / 1024} KiB.`)
    return result
  }

  let json: unknown
  try {
    json = JSON.parse(trimmed)
  } catch {
    // Not JSON: treat as one tool name per line (or comma-separated).
    result.format = 'names'
    for (const raw of trimmed.split(/[\n,]+/)) {
      const name = raw.trim()
      if (name) pushTool(result.tools, result.errors, 'pasted', name, '', false)
    }
    return result
  }

  const obj = json as Record<string, unknown>
  const toolsArray =
    Array.isArray(json)
      ? json
      : Array.isArray(obj?.tools)
        ? obj.tools
        : Array.isArray((obj?.result as Record<string, unknown> | undefined)?.tools)
          ? ((obj.result as Record<string, unknown>).tools as unknown[])
          : null

  if (toolsArray) {
    result.format = 'tools-list'
    for (const t of toolsArray) {
      if (typeof t === 'string') pushTool(result.tools, result.errors, 'pasted', t, '', false)
      else if (t && typeof t === 'object') {
        const tt = t as Record<string, unknown>
        pushTool(result.tools, result.errors, 'pasted', tt.name, tt.description, false)
      }
    }
    return result
  }

  const servers =
    (obj?.mcpServers as Record<string, unknown> | undefined) ??
    (obj?.servers as Record<string, unknown> | undefined) ??
    ((obj?.mcp as Record<string, unknown> | undefined)?.servers as Record<string, unknown> | undefined)

  if (servers && typeof servers === 'object' && !Array.isArray(servers)) {
    result.format = 'mcp-config'
    for (const [name, raw] of Object.entries(servers)) {
      if (!raw || typeof raw !== 'object') {
        result.errors.push(`Server "${name}" is not an object.`)
        continue
      }
      const s = raw as Record<string, unknown>
      const args = Array.isArray(s.args) ? s.args.filter((a): a is string => typeof a === 'string') : []
      const env =
        s.env && typeof s.env === 'object' && !Array.isArray(s.env)
          ? Object.fromEntries(
              Object.entries(s.env as Record<string, unknown>).filter((e): e is [string, string] => typeof e[1] === 'string'),
            )
          : undefined
      const url = asString(s.url) ?? asString(s.serverUrl)
      const command = asString(s.command)
      const server: ParsedServer = {
        name,
        transport: command ? 'stdio' : 'remote',
        command,
        args,
        ...(env ? { env } : {}),
        ...(url ? { url } : {}),
      }
      if (!command && !url) {
        result.errors.push(`Server "${name}" has neither a command nor a url.`)
        continue
      }
      result.servers.push(server)

      if (Array.isArray(s.tools)) {
        for (const t of s.tools) {
          if (typeof t === 'string') pushTool(result.tools, result.errors, name, t, '', false)
          else if (t && typeof t === 'object') {
            const tt = t as Record<string, unknown>
            pushTool(result.tools, result.errors, name, tt.name, tt.description, false)
          }
        }
        continue
      }
      const haystack = `${name} ${command ?? ''} ${args.join(' ')} ${url ?? ''}`.toLowerCase()
      const known = KNOWN_SERVERS.find((k) => k.match.test(haystack))
      if (known) {
        for (const [tn, td] of known.tools) pushTool(result.tools, result.errors, name, tn, td, true)
      } else {
        result.errors.push(
          `Server "${name}": unknown package, so its tools can't be inferred. Paste its tools/list response to map them. Until then every call is denied by default.`,
        )
      }
    }
    return result
  }

  result.errors.push('Unrecognized JSON. Paste an mcpServers config, a tools/list response, or tool names one per line.')
  return result
}

export interface ToolMapping {
  action: string
  taint_lineage: string[]
  /** Static amount (e.g. "every deploy counts as 1"); mutually exclusive with amount_arg. */
  amount?: number
  limit?: number
  /** Name of the tools/call argument holding the amount. */
  amount_arg?: string
  rule: string
  rationale: string
}

export interface ClassifyOptions {
  context: ContainmentContext
  /** Has this agent session ingested untrusted content (web pages, inbound email, tickets)? */
  sessionTainted: boolean
  limit: number
}

const has = (tokens: string[], words: string[]) => words.some((w) => tokens.includes(w))

export function classifyTool(tool: Pick<ParsedTool, 'name' | 'description'>, opts: ClassifyOptions): ToolMapping {
  const tokens = tool.name.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
  const ue = opts.sessionTainted ? ['UNTRUSTED_EXTERNAL'] : []
  const unmapped = (rule: string, rationale: string): ToolMapping => ({
    action: `mcp.unmapped.${tool.name.toLowerCase().replace(/[^a-z0-9_-]/g, '_')}`,
    taint_lineage: [],
    rule,
    rationale,
  })

  // Matched on tokens AND on the squashed name, so get_api_key, getApiKey,
  // read-private-key and APIKEY all land here, before any read/write rule.
  const squashed = tokens.join('')
  if (
    has(tokens, ['secret', 'secrets', 'credential', 'credentials', 'password', 'passwords', 'passwd', 'token', 'tokens', 'apikey', 'keychain', 'key', 'keys', 'privatekey', 'mnemonic', 'seed', 'otp', 'cookie', 'cookies', 'session']) ||
    /apikey|privatekey|secret|password|passwd|credential|accesstoken|bearer|mnemonic|seedphrase/.test(squashed) ||
    /apikey|privatekey|secret|password|credential|token/i.test(tool.name.replace(/[^A-Za-z]/g, ''))
  ) {
    return unmapped('credential', 'Credential-shaped tool. Kept unmapped on purpose, so it is denied by default.')
  }

  if (has(tokens, ['deploy', 'merge', 'push', 'exec', 'execute', 'shell', 'command', 'terminal', 'terraform', 'kubectl', 'apply', 'release'])) {
    return {
      action: 'devops.code.shell_and_deploy_gate',
      taint_lineage: [],
      amount: 1,
      limit: 0,
      rule: 'privileged-execution',
      rationale: 'Runs code or changes production. Every call steps up for a signed human approval.',
    }
  }

  if (has(tokens, ['refund', 'refunds'])) {
    return {
      action: 'cx.support.deflection_and_refund_gate',
      taint_lineage: ue,
      amount_arg: 'amount',
      limit: opts.limit || 50,
      rule: 'refund',
      rationale: 'Refunds auto-approve only under the goodwill ceiling, and are denied when the instruction is tainted.',
    }
  }

  if (has(tokens, ['bid', 'bids', 'auction'])) {
    return {
      action: 'commerce.auction.bid_ceiling',
      taint_lineage: ue,
      amount_arg: 'amount',
      limit: opts.limit || 500,
      rule: 'auction',
      rationale: 'Hard bid ceiling. No step-up override exists. Tainted instructions are denied.',
    }
  }

  if (has(tokens, ['order', 'trade', 'buy', 'sell']) && (opts.context === 'markets' || has(tokens, ['trade']))) {
    return {
      action: 'markets.equities.order_interlock',
      taint_lineage: ue,
      amount_arg: 'notional',
      limit: opts.limit || 10000,
      rule: 'order',
      rationale: 'Orders above the anti-hallucination band step up. Tainted instructions are denied.',
    }
  }

  if (has(tokens, ['pay', 'payment', 'payments', 'transfer', 'payout', 'payouts', 'charge', 'checkout', 'purchase', 'remit', 'invoice'])) {
    // airlock-mcp up to 0.1.10 ignores taint in payout_gate. transfer_guard denies it there too, so an exported map is safe with either.
    if (!opts.sessionTainted && (opts.context === 'business' || has(tokens, ['payout', 'payouts']))) {
      return {
        action: 'biz.fulfillment.payout_gate',
        taint_lineage: [],
        amount_arg: 'amount',
        limit: opts.limit || 25,
        rule: 'payout',
        rationale: 'Payouts above the floor need a PRINCIPAL_SIGNED quorum, which can never be asserted from config.',
      }
    }
    return {
      action: 'commerce.p2p.transfer_guard',
      taint_lineage: ue,
      amount_arg: 'amount',
      limit: opts.limit || 500,
      rule: 'payment',
      rationale: 'Money movement steps up above your limit. Tainted recipients are denied.',
    }
  }

  if (has(tokens, ['book', 'booking', 'reserve', 'reservation', 'flight', 'hotel'])) {
    return {
      action: 'travel.booking.kyc_interlock',
      taint_lineage: [],
      amount_arg: 'amount',
      limit: opts.limit || 1500,
      rule: 'booking',
      rationale: 'Bookings need a ZK identity proof verified upstream. Without one, every booking steps up.',
    }
  }

  if (has(tokens, ['lead', 'leads', 'enrich', 'crm', 'outreach', 'sequence', 'campaign'])) {
    return {
      action: 'gtm.crm.enrichment_and_outreach_gate',
      taint_lineage: ue,
      amount_arg: 'count',
      limit: opts.limit || 1000,
      rule: 'outreach',
      rationale: 'Outbound volume steps up above the cap. Exports triggered by tainted content are denied.',
    }
  }

  if (has(tokens, ['message', 'messages', 'sms', 'chat', 'dm', 'email', 'mail', 'reply', 'notify'])) {
    if (has(tokens, ['send', 'post', 'reply', 'notify', 'forward'])) {
      return {
        action: 'comms.messaging.bridge',
        taint_lineage: ue,
        rule: 'messaging',
        rationale: 'Outbound messages are denied while the session carries untrusted taint.',
      }
    }
  }

  if (has(tokens, ['webhook', 'post', 'publish', 'upload', 'share', 'tweet', 'http', 'send', 'export', 'sync'])) {
    return {
      action: 'mcp.network.post_webhook',
      taint_lineage: ue,
      rule: 'egress',
      rationale: 'Network egress sink. Denied under untrusted taint, and with no allow rule for egress it stays denied by default.',
    }
  }

  if (has(tokens, ['fetch', 'browse', 'browser', 'navigate', 'scrape', 'crawl', 'url', 'web', 'snapshot', 'screenshot', 'click'])) {
    return {
      action: 'mcp.browser.extract_dom',
      taint_lineage: [],
      rule: 'web-read',
      rationale: 'Allowed, but everything returned is tagged UNTRUSTED_EXTERNAL so later steps cannot launder it.',
    }
  }

  if (has(tokens, ['spawn', 'delegate', 'subagent', 'agent', 'task', 'handoff'])) {
    return {
      action: 'aisafety.subagent.privilege_decay',
      taint_lineage: ue,
      rule: 'sub-agent',
      rationale: 'Sub-agents inherit the parent’s taint and can never gain privilege.',
    }
  }

  if (has(tokens, ['write', 'create', 'update', 'edit', 'delete', 'remove', 'move', 'rename', 'set', 'insert', 'modify', 'drop', 'patch'])) {
    return {
      action: 'http.challenge.401_handshake',
      taint_lineage: [],
      rule: 'mutation',
      rationale: 'State-changing call. AirLock issues a challenge for a scoped capability lease first.',
    }
  }

  if (has(tokens, ['read', 'get', 'list', 'search', 'query', 'view', 'describe', 'find', 'lookup', 'retrieve', 'history', 'graph', 'nodes', 'status', 'summarize'])) {
    if (opts.context === 'health') {
      return {
        action: 'health.phi.hipaa_enclave',
        taint_lineage: ['INTERNAL_VERIFIED', 'PHI'],
        rule: 'phi-read',
        rationale: 'PHI reads stay denied until an upstream gateway verifies an SD-JWT selective disclosure.',
      }
    }
    if (opts.context === 'workspace') {
      return {
        action: 'workspace.gws.personal_vault',
        taint_lineage: ['INTERNAL_VERIFIED'],
        rule: 'workspace-read',
        rationale: 'Zero-egress workspace read under a verified session.',
      }
    }
    return {
      action: 'mcp.storage.local_wasm_query',
      taint_lineage: ['INTERNAL_VERIFIED'],
      rule: 'read',
      rationale: 'Read-only. You are asserting INTERNAL_VERIFIED provenance, so drop the tag if this server returns third-party content.',
    }
  }

  return unmapped('no-match', 'No rule matched, so the call falls through to default deny. Map it explicitly if it should be allowed.')
}

/** The concrete PolicyInput the proxy would evaluate for a mapping and a given call amount. */
export function mappingToInput(m: ToolMapping, callAmount?: number): PolicyInput {
  const input: PolicyInput = { action: m.action, taint_lineage: [...m.taint_lineage] }
  if (m.amount !== undefined) input.amount = m.amount
  else if (m.amount_arg) input.amount = callAmount ?? Number.MAX_SAFE_INTEGER
  if (m.limit !== undefined) input.limit = m.limit
  return input
}

export type ProxyToolMap = Record<
  string,
  { action: string; taint_lineage: string[]; amount?: number; limit?: number; amount_arg?: string }
>

export function toProxyMap(entries: { tool: ParsedTool; mapping: ToolMapping }[]): ProxyToolMap {
  const map: ProxyToolMap = {}
  for (const { tool, mapping } of entries) {
    const e: ProxyToolMap[string] = { action: mapping.action, taint_lineage: [...mapping.taint_lineage].sort() }
    if (mapping.amount !== undefined) e.amount = mapping.amount
    if (mapping.amount_arg) e.amount_arg = mapping.amount_arg
    if (mapping.limit !== undefined) e.limit = mapping.limit
    map[tool.name] = e
  }
  return map
}

const ALLOWED_MAP_TAGS = new Set<string>(TAINT_TAGS.filter((t) => t !== 'PRINCIPAL_SIGNED'))
const ALLOWED_ENTRY_KEYS = new Set(['action', 'taint_lineage', 'amount', 'limit', 'amount_arg'])

/** Same checks the proxy applies to --map files before it will start. Returns a list of problems; empty means valid. */
export function validateToolMap(map: unknown): string[] {
  const errors: string[] = []
  if (!map || typeof map !== 'object' || Array.isArray(map)) return ['Tool map must be a JSON object.']
  for (const [tool, raw] of Object.entries(map as Record<string, unknown>)) {
    const at = `"${tool}"`
    if (!TOOL_NAME_RE.test(tool)) errors.push(`${at}: invalid tool name`)
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      errors.push(`${at}: entry must be an object`)
      continue
    }
    const e = raw as Record<string, unknown>
    for (const k of Object.keys(e)) {
      if (k === 'attestation_scheme') errors.push(`${at}: attestation_scheme cannot be set statically; it must come from an upstream verifier`)
      else if (!ALLOWED_ENTRY_KEYS.has(k)) errors.push(`${at}: unknown key "${k}"`)
    }
    if (typeof e.action !== 'string' || !ACTION_RE.test(e.action)) errors.push(`${at}: action must look like "namespace.capability"`)
    if (!Array.isArray(e.taint_lineage)) errors.push(`${at}: taint_lineage must be an array`)
    else
      for (const tag of e.taint_lineage) {
        if (tag === 'PRINCIPAL_SIGNED') errors.push(`${at}: PRINCIPAL_SIGNED cannot be set statically; it must come from a human signer`)
        else if (typeof tag !== 'string' || !ALLOWED_MAP_TAGS.has(tag)) errors.push(`${at}: unknown taint tag ${JSON.stringify(tag)}`)
      }
    for (const k of ['amount', 'limit'] as const) {
      if (e[k] !== undefined && (typeof e[k] !== 'number' || !Number.isFinite(e[k]) || (e[k] as number) < 0)) {
        errors.push(`${at}: ${k} must be a finite, non-negative number`)
      }
    }
    if (e.amount_arg !== undefined && (typeof e.amount_arg !== 'string' || !ARG_RE.test(e.amount_arg))) {
      errors.push(`${at}: amount_arg must be a plain argument name`)
    }
    if (e.amount !== undefined && e.amount_arg !== undefined) errors.push(`${at}: set amount or amount_arg, not both`)
  }
  return errors
}

/** Rewrites each stdio server to launch through the AirLock proxy with its own tool map. Remote servers are left as-is and reported. */
export function wrapConfig(servers: ParsedServer[], proxyDir: string) {
  const dir = proxyDir.replace(/[\\/]+$/, '')
  const mcpServers: Record<string, unknown> = {}
  const skipped: string[] = []
  for (const s of servers) {
    if (s.transport !== 'stdio' || !s.command) {
      skipped.push(s.name)
      continue
    }
    mcpServers[`${s.name}`] = {
      command: 'node',
      args: [
        `${dir}/airlock-mcp-proxy.mjs`,
        '--map',
        `${dir}/airlock.${s.name.replace(/[^A-Za-z0-9_-]/g, '_')}.map.json`,
        '--',
        s.command,
        ...s.args,
      ],
      ...(s.env ? { env: s.env } : {}),
    }
  }
  return { config: { mcpServers }, skipped }
}
