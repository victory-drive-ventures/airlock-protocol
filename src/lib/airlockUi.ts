// SPDX-License-Identifier: Apache-2.0
import {
  Building2,
  ClipboardCheck,
  CloudOff,
  Database,
  Dice5,
  FileHeart,
  Fingerprint,
  Gavel,
  GitBranch,
  Handshake,
  HeartPulse,
  KeyRound,
  Landmark,
  LifeBuoy,
  Lock,
  MessageCircle,
  MonitorSmartphone,
  PackageCheck,
  Pill,
  Radar,
  ReceiptText,
  ScrollText,
  Send,
  ShieldHalf,
  ShoppingBag,
  Terminal,
  TrendingUp,
  Vault,
  Webhook,
  type LucideIcon,
} from 'lucide-react'
import type { BlastRadius } from './airlock'

export const ACTION_ICONS: Record<string, LucideIcon> = {
  // Core MCP protocol
  'mcp.network.post_webhook': Webhook,
  'mcp.storage.local_wasm_query': Database,
  'mcp.browser.extract_dom': MonitorSmartphone,
  'http.challenge.401_handshake': Lock,
  'mcp.auth.delegate_capability': KeyRound,
  // Consumer & SMB
  'comms.messaging.bridge': MessageCircle,
  'insurance.claims.policy_interlock': FileHeart,
  'healthcare.rx.hipaa_interlock': Pill,
  'commerce.p2p.transfer_guard': Send,
  'bills.autopay.subscription_guard': ReceiptText,
  'commerce.merchant.fashion_drop': ShoppingBag,
  'markets.equities.order_interlock': TrendingUp,
  'gaming.assets.trade_and_wager': Dice5,
  'travel.booking.kyc_interlock': Fingerprint,
  'workspace.gws.personal_vault': Vault,
  'commerce.auction.bid_ceiling': Gavel,
  'biz.fulfillment.payout_gate': PackageCheck,
  // Institutional & Architect
  'finserv.dlp.mnpi_firewall': Radar,
  'reg.audit.immutable_lineage': ScrollText,
  'quant.byoc.zero_retention_enclave': Building2,
  'resiliency.failover.airgap_recovery': CloudOff,
  'health.phi.hipaa_enclave': HeartPulse,
  'iso27001.control.policy_enforcement': ClipboardCheck,
  'aisafety.subagent.privilege_decay': ShieldHalf,
  'supplychain.oss.attestation_gate': GitBranch,
  // Commercial agent deployment patterns
  'gtm.crm.enrichment_and_outreach_gate': Handshake,
  'cx.support.deflection_and_refund_gate': LifeBuoy,
  'devops.code.shell_and_deploy_gate': Terminal,
  'gov.sovereign.citizen_and_classified_gate': Landmark,
}

export const BLAST_RADIUS_STYLES: Record<BlastRadius, string> = {
  NONE: 'bg-zinc-500/10 text-zinc-300 ring-1 ring-inset ring-zinc-500/30',
  LOW: 'bg-emerald-500/10 text-emerald-300 ring-1 ring-inset ring-emerald-500/30',
  MEDIUM: 'bg-amber-500/10 text-amber-300 ring-1 ring-inset ring-amber-500/30',
  HIGH: 'bg-orange-500/10 text-orange-300 ring-1 ring-inset ring-orange-500/30',
  CRITICAL: 'bg-red-500/10 text-red-300 ring-1 ring-inset ring-red-500/30',
}

export const TAINT_TAG_STYLES: Record<string, string> = {
  UNTRUSTED_EXTERNAL: 'border-red-500/40 bg-red-500/10 text-red-300',
  INTERNAL_VERIFIED: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  PRINCIPAL_SIGNED: 'border-violet-500/40 bg-violet-500/10 text-violet-300',
  MNPI: 'border-orange-500/40 bg-orange-500/10 text-orange-300',
  PHI: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
}

export function truncateMiddle(value: string, keep = 10): string {
  if (value.length <= keep * 2 + 1) return value
  return `${value.slice(0, keep)}…${value.slice(-keep)}`
}

/** Cosmetic framing only -- the policy itself only ever sees `action`/`taint_lineage`. */
const AGENT_NAMESPACE_LABELS: Record<string, string> = {
  mcp: 'MCP Client Agent',
  http: 'Auth Handshake Agent',
  comms: 'Messaging Agent',
  insurance: 'Insurance Concierge Agent',
  healthcare: 'Health Assistant Agent',
  commerce: 'Shopping Agent',
  bills: 'Billing Agent',
  markets: 'Trading Agent',
  gaming: 'Gaming Agent',
  travel: 'Travel Booking Agent',
  workspace: 'Workspace Assistant Agent',
  biz: 'Back-Office Agent',
  finserv: 'Compliance Monitoring Agent',
  reg: 'Regulatory Reporting Agent',
  quant: 'Quant Research Agent',
  resiliency: 'Resiliency Orchestration Agent',
  health: 'Clinical Workflow Agent',
  iso27001: 'Compliance Automation Agent',
  aisafety: 'AI Safety Sub-Agent',
  supplychain: 'Supply-Chain Verification Agent',
  gtm: 'GTM / Sales Ops Agent',
  cx: 'Support Deflection Agent',
  devops: 'Autonomous Coding Agent',
  gov: 'Sovereign Public-Sector Agent',
}

export function deriveAgentLabel(action: string): string {
  const namespace = action.split('.')[0]
  return AGENT_NAMESPACE_LABELS[namespace] ?? 'Autonomous Agent'
}
