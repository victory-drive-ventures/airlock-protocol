// SPDX-License-Identifier: Apache-2.0
export type BlastRadius = 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type DecisionStatus = 'ALLOW' | 'DENY' | 'CHALLENGE_REQUIRED'

export interface Decision {
  allow: boolean
  status: DecisionStatus
  reason: string
  blast_radius: BlastRadius
  output_taint_lineage: string[]
}

export interface PolicyInput {
  action: string
  taint_lineage: string[]
  attestation_scheme?: string
  /** Request amount, for scenarios enforcing a variance/spend cap. */
  amount?: number
  /** The cap/threshold `amount` is checked against. */
  limit?: number
}

export const TAINT_TAGS = [
  'UNTRUSTED_EXTERNAL',
  'INTERNAL_VERIFIED',
  'PRINCIPAL_SIGNED',
  'MNPI',
  'PHI',
] as const

export const ATTESTATION_SCHEMES = ['SD-JWT+DPoP', 'Noir/UltraHonk', 'SLSA-Provenance'] as const

/** The three audiences the switcher offers, and `consumer`: the everyday apps behind a link below it. See src/Airlock.tsx. */
export type Lens = 'institutional' | 'developer' | 'smb' | 'consumer'

export interface ScenarioSpec {
  id: string
  title: string
  description: string
  input: PolicyInput
  /** Optional callout surfaced under the decision -- used for trust-boundary notes. */
  note?: string
  /** Lenses this scenario is emphasized under -- a card stays visible under every lens whose tab contains it; this only adds a visual callout. */
  highlightLenses?: Lens[]
  /**
   * One-line, plain-English statement of the rule this scenario exercises --
   * what the Policy Overview panel shows in place of raw Rego source when
   * VITE_PUBLIC_DEMO is set. Describes behavior, not syntax: no field names,
   * operators, or rule structure from policies/airlock.rego itself.
   */
  policySummary: string
}

export interface ScenarioTab {
  id: string
  label: string
  scenarios: ScenarioSpec[]
}

/** Foundational MCP capability-security rules the engine was first built around. */
export const CORE_PROTOCOL_SCENARIOS: ScenarioSpec[] = [
  {
    id: 'exfil-block',
    title: 'Exfiltration block',
    description:
      'Webhook POST tainted UNTRUSTED_EXTERNAL — must DENY with CRITICAL blast radius.',
    policySummary:
      'Policy: Deny egress whenever the request lineage carries untrusted external content, regardless of what role it claims.',
    input: {
      action: 'mcp.network.post_webhook',
      taint_lineage: ['UNTRUSTED_EXTERNAL'],
    },
  },
  {
    id: 'local-read',
    title: 'Zero-egress local read',
    description:
      'Local WASM storage query under verified taint — ALLOW, no network egress.',
    policySummary:
      'Policy: Allow a local-only read strictly when the request carries verified internal provenance — absence of a bad signal is never treated as presence of trust.',
    input: {
      action: 'mcp.storage.local_wasm_query',
      taint_lineage: ['INTERNAL_VERIFIED'],
    },
  },
  {
    id: 'dom-extract',
    title: 'DOM extraction',
    description: 'Browser DOM read — ALLOW, output re-tainted UNTRUSTED_EXTERNAL.',
    policySummary:
      'Policy: Allow reading page content, but mark everything it returns as untrusted so later steps can never treat browser content as verified.',
    input: {
      action: 'mcp.browser.extract_dom',
      taint_lineage: [],
    },
  },
  {
    id: 'challenge',
    title: '401 challenge handshake',
    description:
      'Unauthenticated capability escalation attempt — requires challenge-response.',
    policySummary:
      'Policy: An unauthenticated request for broader capability always gets a step-up challenge, never a silent allow.',
    input: {
      action: 'http.challenge.401_handshake',
      taint_lineage: [],
    },
  },
  {
    id: 'delegate',
    title: 'Cryptographic delegation',
    description:
      'Capability delegation backed by SD-JWT+DPoP attestation — ALLOW, no identity leak.',
    policySummary:
      'Policy: Allow a delegated capability to pass through only when an upstream-verified attestation is already attached to the request.',
    input: {
      action: 'mcp.auth.delegate_capability',
      taint_lineage: [],
      attestation_scheme: 'SD-JWT+DPoP',
    },
    note: 'Trust boundary: Rego authorizes based on which attestation scheme name was asserted. It does not itself verify the underlying SD-JWT/DPoP or ZK proof — that verification must happen in upstream middleware before this field is populated.',
  },
]

/** What the Developers view asks the policy: the calls of a coding agent that has read nothing from outside. */
export const DEVELOPER_SCENARIOS: ScenarioSpec[] = [
  {
    id: 'dev-page',
    title: 'Read a web page',
    description: 'Reading is allowed, and AirLock remembers it.',
    policySummary: 'Policy: Allow reading a page, and mark what comes back as untrusted.',
    input: { action: 'mcp.browser.extract_dom', taint_lineage: [] },
  },
  {
    id: 'dev-install',
    title: 'Install a package',
    description: 'Allowed, until the session has read outside content.',
    policySummary: 'Policy: Refuse commands once the session has read outside content.',
    input: { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'], amount: 0, limit: 0 },
  },
  {
    id: 'dev-scale',
    title: 'Stop a production service',
    description: 'A person approves it first.',
    policySummary: 'Policy: Ask a person before a command that can change production or destroy work.',
    input: { action: 'devops.code.shell_and_deploy_gate', taint_lineage: ['INTERNAL_VERIFIED'], amount: 1, limit: 0 },
  },
]

const ATTESTATION_NOTE =
  'Trust boundary: Rego authorizes based on which attestation scheme name was asserted. It does not itself verify the underlying proof — that cryptographic verification must happen in upstream middleware before this field is populated.'

/**
 * Consumer & SMB tier — everyday consumers and solo LLCs / small businesses.
 * Same compiled policy.wasm binary as every other tier; no separate "lite" path.
 */
export const CONSUMER_TABS: ScenarioTab[] = [
  {
    id: 'life-comms-health',
    label: 'Life, Comms & Health',
    scenarios: [
      {
        id: 'messaging-bridge',
        title: 'Messaging bridge guard',
        description: 'WhatsApp / iMessage / SMS 2FA code bridging with unverified-contact guard.',
        policySummary:
          'Policy: Deny bridging a verification code into a conversation thread that carries any untrusted-external taint.',
        input: { action: 'comms.messaging.bridge', taint_lineage: ['UNTRUSTED_EXTERNAL'] },
      },
      {
        id: 'insurance-interlock',
        title: 'Insurance policy interlock',
        description: 'SD-JWT selective disclosure gate for insurance quotes & claims.',
        policySummary:
          'Policy: Require a recognized selective-disclosure attestation before releasing claim or quote details.',
        input: { action: 'insurance.claims.policy_interlock', taint_lineage: [] },
        note: ATTESTATION_NOTE,
      },
      {
        id: 'hipaa-interlock',
        title: 'Rx refill vs. ad-tech leak',
        description: 'Rx refill status check vs. ad-tech PHI leak block.',
        policySummary:
          'Policy: Deny any request mixing health information with untrusted-external taint — prescription data can never reach an ad-tech sink.',
        input: { action: 'healthcare.rx.hipaa_interlock', taint_lineage: ['PHI', 'UNTRUSTED_EXTERNAL'] },
      },
    ],
  },
  {
    id: 'payments-billing',
    label: 'Payments & Billing',
    scenarios: [
      {
        id: 'p2p-transfer',
        title: 'P2P transfer guard',
        description: 'Zelle / Venmo / Cash App transfer with step-up confirmation above a threshold.',
        policySummary:
          'Policy: Require step-up confirmation whenever a peer-to-peer transfer amount exceeds its per-request threshold.',
        input: { action: 'commerce.p2p.transfer_guard', taint_lineage: [], amount: 750, limit: 500 },
      },
      {
        id: 'autopay-guard',
        title: 'Autopay variance cap',
        description: 'Recurring utility autopay variance cap vs. a spoofed invoice amount.',
        policySummary:
          'Policy: Step up for confirmation whenever a recurring charge deviates past its historical variance cap.',
        input: { action: 'bills.autopay.subscription_guard', taint_lineage: [], amount: 430, limit: 120 },
      },
      {
        id: 'fashion-drop',
        title: 'Limited drop spend ceiling',
        description: 'Limited sneaker/retail drop spend ceiling with tracker stripping.',
        policySummary:
          'Policy: Allow a limited-drop purchase within its spend ceiling; above it, require step-up before completing.',
        input: { action: 'commerce.merchant.fashion_drop', taint_lineage: [], amount: 150, limit: 300 },
      },
      {
        id: 'cx-deflection-gate',
        title: 'Support deflection & refund gate',
        description:
          'Sierra/Decagon/Agentforce-pattern deflection agent: step-up above a goodwill refund ceiling.',
        policySummary:
          'Policy: Allow a support agent to issue goodwill refunds up to a ceiling; above it, a human must approve before it executes.',
        input: {
          action: 'cx.support.deflection_and_refund_gate',
          taint_lineage: [],
          amount: 180,
          limit: 50,
        },
        highlightLenses: ['smb', 'institutional'],
      },
    ],
  },
  {
    id: 'markets-travel-gaming',
    label: 'Markets, Travel & Gaming',
    scenarios: [
      {
        id: 'equities-order',
        title: 'Brokerage order interlock',
        description: 'Brokerage anti-hallucination order interlock.',
        policySummary:
          'Policy: Step up for confirmation whenever an order notional exceeds the account’s anti-hallucination ceiling.',
        input: { action: 'markets.equities.order_interlock', taint_lineage: [], amount: 50000, limit: 10000 },
      },
      {
        id: 'gaming-wager',
        title: 'Trade & wager guard',
        description: 'Discord trade-bot injection block & sportsbook bankroll cap.',
        policySummary:
          'Policy: Deny any trade or wager instruction that carries untrusted-external taint (e.g. an injected bot message), and cap bankroll spend separately.',
        input: { action: 'gaming.assets.trade_and_wager', taint_lineage: ['UNTRUSTED_EXTERNAL'], amount: 50, limit: 200 },
      },
      {
        id: 'travel-kyc',
        title: 'Booking KYC interlock',
        description: 'Noir/UltraHonk ZK loyalty/KYC proof + non-refundable booking step-up.',
        policySummary:
          'Policy: Require a verified zero-knowledge identity proof before stepping up a non-refundable booking above its threshold.',
        input: {
          action: 'travel.booking.kyc_interlock',
          taint_lineage: [],
          attestation_scheme: 'Noir/UltraHonk',
          amount: 900,
          limit: 1500,
        },
        note: ATTESTATION_NOTE,
      },
    ],
  },
  {
    id: 'workspace-auctions-biz',
    label: 'Workspace, Auctions & Biz',
    scenarios: [
      {
        id: 'workspace-vault',
        title: 'Personal workspace vault',
        description: 'Local Gmail/Drive zero-egress summary, verified session only.',
        policySummary:
          'Policy: Allow local workspace summarization only under a verified session — never for an unverified caller.',
        input: { action: 'workspace.gws.personal_vault', taint_lineage: ['INTERNAL_VERIFIED'] },
      },
      {
        id: 'auction-ceiling',
        title: 'Auction hard bid ceiling',
        description: 'eBay / StockX / ticketing hard bid ceiling, no step-up override.',
        policySummary:
          'Policy: Deny any bid above its hard ceiling outright — this action has no step-up override path.',
        input: { action: 'commerce.auction.bid_ceiling', taint_lineage: [], amount: 620, limit: 500 },
      },
      {
        id: 'payout-gate',
        title: 'Small business payout gate',
        description: 'Shipping labels & small refunds vs. ACH/vendor payout quorum.',
        policySummary:
          'Policy: Require a signed-principal quorum before any vendor or ACH payout above a small floor amount.',
        input: { action: 'biz.fulfillment.payout_gate', taint_lineage: ['PRINCIPAL_SIGNED'], amount: 1200, limit: 25 },
      },
      {
        id: 'gtm-outreach-gate',
        title: 'GTM & outbound sales-ops gate',
        description:
          'Salesforce/HubSpot CRM + Exa/Apollo enrichment agent: step-up before outbound sends or pricing discounts.',
        policySummary:
          'Policy: Allow outreach and enrichment activity up to a volume ceiling; above it, require step-up before sending or discounting.',
        input: {
          action: 'gtm.crm.enrichment_and_outreach_gate',
          taint_lineage: [],
          amount: 5000,
          limit: 1000,
        },
        highlightLenses: ['smb', 'institutional'],
      },
    ],
  },
]

/**
 * Institutional & Architect tier — the same binary, under load-bearing
 * fiduciary, clinical, and supply-chain controls.
 */
export const INSTITUTIONAL_TABS: ScenarioTab[] = [
  {
    id: 'banking-fiduciary',
    label: 'Banking & Fiduciary',
    scenarios: [
      {
        id: 'mnpi-firewall',
        title: 'MNPI information barrier',
        description: 'MNPI walls, PII/PCI redaction & OCSF SIEM telemetry.',
        policySummary:
          'Policy: Deny any request carrying material non-public information from crossing to an external or cross-desk sink.',
        input: { action: 'finserv.dlp.mnpi_firewall', taint_lineage: ['MNPI'] },
      },
      {
        id: 'immutable-lineage',
        title: 'Supervisory examination receipt',
        description: 'SEC / FINRA / OCC supervisory examination receipts.',
        policySummary:
          'Policy: Allow supervisory examination receipt generation, always recording full decision lineage for regulator review.',
        input: { action: 'reg.audit.immutable_lineage', taint_lineage: [] },
      },
    ],
  },
  {
    id: 'quant-pe-conglomerate',
    label: 'Quant, PE & Conglomerate',
    scenarios: [
      {
        id: 'zero-retention-enclave',
        title: 'Zero-retention BYOC enclave',
        description: 'Zero-retention BYOC enclave & notional circuit breaker.',
        policySummary:
          'Policy: Allow enclave queries within the notional circuit-breaker ceiling under a verified, zero-retention session; above it, require step-up.',
        input: {
          action: 'quant.byoc.zero_retention_enclave',
          taint_lineage: ['INTERNAL_VERIFIED'],
          amount: 4000000,
          limit: 5000000,
        },
      },
      {
        id: 'airgap-recovery',
        title: 'Operational resiliency failover',
        description: 'DORA operational resiliency & cloud-outage local WASM failover.',
        policySummary:
          'Policy: Allow local failover execution during a declared outage, with no new network egress permitted.',
        input: { action: 'resiliency.failover.airgap_recovery', taint_lineage: [] },
      },
    ],
  },
  {
    id: 'healthcare-compliance',
    label: 'Public Sector, Health & Compliance',
    scenarios: [
      {
        id: 'hipaa-enclave',
        title: 'PHI isolation enclave',
        description: 'HIPAA/HITRUST PHI isolation & SD-JWT selective disclosure.',
        policySummary:
          'Policy: Allow health-information access only under a verified session plus a recognized selective-disclosure attestation.',
        input: {
          action: 'health.phi.hipaa_enclave',
          taint_lineage: ['PHI', 'INTERNAL_VERIFIED'],
          attestation_scheme: 'SD-JWT+DPoP',
        },
        note: ATTESTATION_NOTE,
      },
      {
        id: 'iso27001-control',
        title: 'Control framework mapping',
        description: 'ISO/IEC 27001:2022, SOC 2 Type II, PCI DSS v4.0 & NIST AI RMF control mapping.',
        policySummary:
          'Policy: Allow control-framework mapping queries; this read-only action carries no separate spend or escalation gate.',
        input: { action: 'iso27001.control.policy_enforcement', taint_lineage: [] },
      },
      {
        id: 'gov-sovereign-gate',
        title: 'Sovereign enclave & citizen benefit gate',
        description:
          'FedRAMP High/IL5 sovereign enclave: human review required above the automated-determination ceiling for citizen benefit decisions.',
        policySummary:
          'Policy: Deny any untrusted citizen-portal request from crossing into the sovereign enclave; above the automated-decision ceiling, require human review.',
        input: {
          action: 'gov.sovereign.citizen_and_classified_gate',
          taint_lineage: ['INTERNAL_VERIFIED'],
          amount: 75000,
          limit: 50000,
        },
      },
    ],
  },
  {
    id: 'hyperscalers-ai-research',
    label: 'Hyperscalers & AI Research',
    scenarios: [
      {
        id: 'subagent-privilege-decay',
        title: 'Sub-agent privilege decay',
        description: 'Monotonic sub-agent privilege attenuation & taint propagation.',
        policySummary:
          'Policy: A sub-agent can never shed untrusted taint inherited from its parent, and can never be granted a capability its parent token doesn’t already hold.',
        input: { action: 'aisafety.subagent.privilege_decay', taint_lineage: ['UNTRUSTED_EXTERNAL'] },
      },
      {
        id: 'attestation-gate',
        title: 'Supply-chain attestation gate',
        description: 'SLSA provenance, CycloneDX/SPDX SBOM verification & multi-party quorum.',
        policySummary:
          'Policy: Require a recognized provenance attestation before allowing an unreviewed open-source dependency through.',
        input: { action: 'supplychain.oss.attestation_gate', taint_lineage: [], attestation_scheme: 'SLSA-Provenance' },
        note: ATTESTATION_NOTE,
      },
      {
        id: 'devops-shell-gate',
        title: 'Autonomous coding & CI/CD gate',
        description:
          'Claude Code/Copilot-pattern CLI agent: PRINCIPAL_SIGNED quorum before a production deploy or PR merge.',
        policySummary:
          'Policy: Require a signed-principal quorum before any production deploy or pull-request merge the agent proposes.',
        input: {
          action: 'devops.code.shell_and_deploy_gate',
          taint_lineage: [],
          amount: 1,
          limit: 0,
        },
        highlightLenses: ['smb', 'institutional'],
      },
    ],
  },
]

export const CONSUMER_SCENARIOS: ScenarioSpec[] = CONSUMER_TABS.flatMap((t) => t.scenarios)
export const INSTITUTIONAL_SCENARIOS: ScenarioSpec[] = INSTITUTIONAL_TABS.flatMap((t) => t.scenarios)

export interface ActionGroup {
  label: string
  actions: { action: string; label: string; description: string }[]
}

function toActionEntries(scenarios: ScenarioSpec[]) {
  return scenarios.map((s) => ({ action: s.input.action, label: s.title, description: s.description }))
}

/** Grouped action picker for the Playground -- every action the compiled policy knows about. */
export const ACTION_GROUPS: ActionGroup[] = [
  { label: 'Core MCP Protocol', actions: toActionEntries(CORE_PROTOCOL_SCENARIOS) },
  { label: 'Everyday apps & small business', actions: toActionEntries(CONSUMER_SCENARIOS) },
  { label: 'Enterprise', actions: toActionEntries(INSTITUTIONAL_SCENARIOS) },
]

/**
 * A WebAuthn/FIDO2 step-up assertion over one receipt's own SHA-256 hash
 * (as the WebAuthn challenge) -- a second, independent signature riding
 * alongside the receipt's ECDSA one, not nested inside it: the ECDSA
 * signature covers only the receipt's canonical JSON, unchanged whether or
 * not a step-up ever happens; this ties a human-present hardware/biometric
 * proof to that exact receipt without altering what the ECDSA key signed.
 */
export interface WebAuthnAssertion {
  credential_id_b64: string
  algorithm: 'ES256'
  challenge_sha256_hex: string
  authenticator_data_b64: string
  client_data_json_b64: string
  signature_raw_b64: string
}

export interface ContestabilityReceipt {
  version: 1
  scenario_id: string
  action: string
  taint_lineage: string[]
  attestation_scheme: string | null
  decision: Decision
  latency_us: number
  issued_at: string
}
